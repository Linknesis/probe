const std = @import("std");
const wss_client = @import("wss_client.zig");
const config = @import("config.zig");
const debug = @import("debug.zig");

var g_allocator: std.mem.Allocator = undefined;
const RunningTest = struct {
    id: []u8,
    active: bool,
    generation: u64,
};
var g_running: std.ArrayList(RunningTest) = .{};
var g_generations: std.StringHashMap(u64) = undefined;
var g_mutex = std.Thread.Mutex{};

pub fn init(allocator: std.mem.Allocator) void {
    g_allocator = allocator;
    g_generations = std.StringHashMap(u64).init(allocator);
}

fn icmpChecksum(data: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += std.mem.readInt(u16, data[i..][0..2], .big);
    }
    if (i < data.len) {
        sum += @as(u32, data[i]) << 8;
    }
    while (sum >> 16 != 0) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return @intCast(~sum & 0xFFFF);
}

fn buildIcmpEchoPacket(id: u16, seq: u16, payload: []const u8) ![]u8 {
    const len = 8 + payload.len;
    const pkt = try g_allocator.alloc(u8, len);
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    pkt[2] = 0;
    pkt[3] = 0;
    std.mem.writeInt(u16, pkt[4..6], id, .big);
    std.mem.writeInt(u16, pkt[6..8], seq, .big);
    @memcpy(pkt[8..], payload);
    const cs = icmpChecksum(pkt);
    std.mem.writeInt(u16, pkt[2..4], cs, .big);
    return pkt;
}

// ICMPv6 Echo Request. Unlike ICMPv4, the checksum is left as zero: Linux
// mandates and automatically computes/fills the ICMPv6 checksum on send for
// raw ICMPv6 sockets (RFC 8200 requires it), including the IPv6 pseudo-header
// which userspace cannot easily compute without knowing the actual source
// address the kernel will pick.
fn buildIcmp6EchoPacket(id: u16, seq: u16, payload: []const u8) ![]u8 {
    const len = 8 + payload.len;
    const pkt = try g_allocator.alloc(u8, len);
    pkt[0] = 128; // Echo Request (ICMPv6)
    pkt[1] = 0;
    pkt[2] = 0;
    pkt[3] = 0;
    std.mem.writeInt(u16, pkt[4..6], id, .big);
    std.mem.writeInt(u16, pkt[6..8], seq, .big);
    @memcpy(pkt[8..], payload);
    return pkt;
}

// Formats an ICMP source address for a hop report. std.net.Address has a
// custom `format` method that must be invoked with the `{f}` specifier in
// Zig 0.15 -- `{any}` bypasses it and dumps the raw struct fields instead,
// which is what was actually happening for every non-IPv4 (i.e. IPv6) hop:
// the "IP" shown was a debug struct dump like
// ".{ .any = .{ .family = 10, ... }" instead of a real IPv6 address.
// Address.format renders as "[addr]:port"; strip the brackets/port since
// callers only want the bare address.
fn formatSrcIp(pa: std.mem.Allocator, src_ip: std.net.Address) ?[]u8 {
    if (src_ip.any.family == std.posix.AF.INET) {
        const ip_addr = @as(u32, @bitCast(src_ip.in.sa.addr));
        return std.fmt.allocPrint(pa, "{d}.{d}.{d}.{d}", .{
            (ip_addr >> 0) & 0xFF,
            (ip_addr >> 8) & 0xFF,
            (ip_addr >> 16) & 0xFF,
            (ip_addr >> 24) & 0xFF,
        }) catch null;
    }
    var buf: [64]u8 = undefined;
    const formatted = std.fmt.bufPrint(&buf, "{f}", .{src_ip}) catch return null;
    const start: usize = if (std.mem.startsWith(u8, formatted, "[")) 1 else 0;
    const end = std.mem.lastIndexOfScalar(u8, formatted, ']') orelse formatted.len;
    return pa.dupe(u8, formatted[start..end]) catch null;
}

// How many cycles' worth of per-hop latency samples to let accumulate
// before the probe self-resets them. Without this, hop_latencies (one
// std.ArrayList(u64) per hop) grows forever for the life of one continuous
// run -- a permanent/unlimited (counts=0) test never calls into any of the
// run* functions again, so nothing ever shrinks it. Every single cycle
// re-serializes and re-sends the WHOLE history-so-far for every hop in
// that cycle's test_result message, not just the newest sample (Core's
// db.upsertMtrHopStats() needs the cumulative shape to compute deltas via
// prev_lat_len). That means both probe memory and per-cycle WS message
// size grow unboundedly with test duration: at a typical 1s interval and a
// modest hop count, a single message crosses the 16 MiB WS frame cap
// (MAX_WS_FRAME_SIZE in wss_client.zig/ws_server.zig) within roughly one
// to a few weeks, after which the frame is rejected and the connection is
// torn down -- and since a plain reconnect does NOT restart this loop
// (only a genuine probe process crash/restart does), the test gets stuck
// silently failing to report, in a repeating disconnect loop, with no
// self-recovery.
//
// The reset below only ever touches the PROBE's own local counters, never
// Core's persisted totals: db.upsertMtrHopStats() already maintains
// sum_ms/sum_sq_ms/sent_total/etc. as running $inc/$min/$max accumulators
// in Mongo, entirely independent of what's in any one wire message.
// Resetting hop_sent/hop_latencies together makes the next cycle's
// sent/latencies-length values smaller than the previous cycle's, which
// upsertMtrHopStats already treats as a "new run" boundary (`h.sent <
// prev.prev_sent or lat_len_i64 < prev.prev_lat_len`) -- the exact same
// heuristic a real pause/resume already relies on -- so the Core-side
// accumulate-forever totals are completely unaffected by this; only the
// redundant, ever-growing per-message history gets discarded.
//
// 300 keeps a message at roughly 40 KB even on a 22-hop path; a much larger
// value lets each message grow to hundreds of KB, a sustained upload of
// megabits for a single test.
const MTR_LATENCY_TRIM_CYCLES: i64 = 300;

fn maybeResetHopHistory(test_id: []const u8, cycle: i64, hop_latencies: *std.ArrayList(std.ArrayList(u64)), hop_sent: *std.ArrayList(u32)) void {
    if (cycle <= 0 or @rem(cycle, MTR_LATENCY_TRIM_CYCLES) != 0) return;
    for (hop_latencies.items) |*lat| lat.clearRetainingCapacity();
    for (hop_sent.items) |*s| s.* = 0;
    // Deliberately logged (not silent): this is the one piece of this fix
    // that can't be confirmed from Core-side symptoms alone -- Core's own
    // accumulated totals never show any sign a reset happened. A grep for
    // this line in a real permanent test's probe log is the way to confirm
    // it's actually firing on schedule rather than trusting the arithmetic.
    std.log.info("MTR hop history self-reset test_id={s} cycle={d}", .{ test_id, cycle });
}

fn putStringMtr(pa: std.mem.Allocator, root: *std.json.ObjectMap, key: []const u8, value: []const u8) void {
    const k = pa.dupe(u8, key) catch return;
    const v = pa.dupe(u8, value) catch { pa.free(k); return; };
    root.put(k, .{ .string = v }) catch { pa.free(k); pa.free(v); };
}

fn sendTestError(test_id: []const u8, reason: []const u8) void {
    sendTestErrorEx(test_id, reason, false);
}

/// permanent: retrying cannot help (the name does not exist, no route), so the
/// Core fails the test at once instead of retrying.
fn sendTestErrorEx(test_id: []const u8, reason: []const u8, permanent: bool) void {
    const pa = std.heap.page_allocator;
    var root = std.json.ObjectMap.init(pa);
    defer {
        var it = root.iterator();
        while (it.next()) |entry| {
            pa.free(entry.key_ptr.*);
            switch (entry.value_ptr.*) {
                .string => |s| pa.free(s),
                else => {},
            }
        }
        root.deinit();
    }
    putStringMtr(pa, &root, "type", "test_error");
    putStringMtr(pa, &root, "test_id", test_id);
    putStringMtr(pa, &root, "probe_uuid", config.get().uuid.?);
    putStringMtr(pa, &root, "error", reason);
    if (permanent) root.put(pa.dupe(u8, "permanent") catch return, .{ .bool = true }) catch return;
    var list = std.ArrayList(u8){};
    defer list.deinit(pa);
    const root_value: std.json.Value = .{ .object = root };
    list.print(pa, "{f}", .{std.json.fmt(root_value, .{})}) catch return;
    std.log.info("MTR sending test_error", .{});
    wss_client.sendJson(list.items);
}

/// False when the system has no route to `addr` (typically an IPv6 target on
/// a host without IPv6). Connecting a UDP socket sends nothing; it only asks
/// the routing table. A host whose only IPv6 addresses are private (fc00::/7)
/// or link-local, with no public IPv6 found by IP discovery, has no IPv6
/// internet either, even when a router advertises a default route (common on
/// virtual machines). Anything inconclusive counts as "has a route".
pub fn hasRouteTo(addr: std.net.Address) bool {
    const sock = std.posix.socket(addr.any.family, std.posix.SOCK.DGRAM, 0) catch |err| return err != error.AddressFamilyNotSupported;
    defer if (@import("builtin").os.tag == .windows) {
        _ = std.os.windows.ws2_32.closesocket(sock);
    } else {
        std.posix.close(sock);
    };
    var a = addr;
    a.setPort(33434);
    std.posix.connect(sock, &a.any, a.getOsSockLen()) catch |err| switch (err) {
        error.NetworkUnreachable, error.AddressNotAvailable, error.AddressFamilyNotSupported => return false,
        else => return true,
    };
    if (addr.any.family != std.posix.AF.INET6 or wss_client.hasPublicIpv6()) return true;
    const dst = addr.in6.sa.addr;
    if (dst[0] & 0xe0 != 0x20) return true; // only global unicast targets (2000::/3)
    var local: std.net.Address = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.net.Address);
    std.posix.getsockname(sock, &local.any, &len) catch return true;
    if (local.any.family != std.posix.AF.INET6) return true;
    const src = local.in6.sa.addr;
    const private_src = (src[0] & 0xfe) == 0xfc or (src[0] == 0xfe and (src[1] & 0xc0) == 0x80);
    return !private_src;
}

pub fn run(test_id: []const u8, target: []const u8, counts_in: i64, _: bool, _: bool, protocol: ?[]const u8, port: ?u16, no_dns: bool, first_ttl: ?u8, max_ttl: ?u8, interval_sec_in: i64, resumed: bool, fresh: bool) void {
    const counts = if (counts_in < 0 or counts_in > 100000) 30 else counts_in;
    const interval_sec = if (interval_sec_in < 1 or interval_sec_in > 300) 1 else interval_sec_in;
    std.log.info("MTR run start test_id={s} target={s} counts={d} resumed={} interval={d} proto={?s} port={?d} no_dns={} first_ttl={?d} max_ttl={?d}", .{ test_id, target, counts, resumed, interval_sec, protocol, port, no_dns, first_ttl, max_ttl });
    const pa = std.heap.page_allocator;
    // This runner owns the page_allocator copies handed to it by
    // wss_client.handleMessage; free them when the run finishes. The g_running
    // and g_generations maps keep their own duped keys, so freeing test_id here
    // is safe.
    defer {
        pa.free(test_id);
        pa.free(target);
        if (protocol) |p| pa.free(p);
    }

    const addr = std.net.Address.parseIp4(target, 0) catch blk: {
        const list = std.net.getAddressList(g_allocator, target, 0) catch |err| {
            std.log.err("MTR DNS resolution failed for target={s}: {any}", .{ target, err });
            // "No such name" will not change on a retry; a DNS server that
            // failed or timed out might answer next time. Only the first
            // start of a new test fails at once: a long test restarted after
            // a reconnect keeps the Core's retries.
            const permanent = err == error.UnknownHostName and fresh;
            var buf: [400]u8 = undefined;
            const reason = std.fmt.bufPrint(&buf, "Could not resolve '{s}'{s}", .{ target, if (permanent) ": no such host name" else ": DNS lookup failed" }) catch "Could not resolve the target";
            sendTestErrorEx(test_id, reason, permanent);
            return;
        };
        defer list.deinit();
        if (list.addrs.len == 0) {
            std.log.err("MTR DNS resolution returned no addresses for target={s}", .{target});
            var buf: [400]u8 = undefined;
            const reason = std.fmt.bufPrint(&buf, "Could not resolve '{s}': no addresses", .{target}) catch "Could not resolve the target";
            sendTestErrorEx(test_id, reason, fresh);
            return;
        }
        break :blk list.addrs[0];
    };

    // Only for the first start of a new test: a long test restarted after a
    // reconnect keeps running through a lost route, where its all-lost
    // cycles are the record of the outage.
    if (fresh and !hasRouteTo(addr)) {
        std.log.err("MTR no route to target={s}", .{target});
        var buf: [400]u8 = undefined;
        const reason = if (addr.any.family == std.posix.AF.INET6)
            std.fmt.bufPrint(&buf, "This probe has no IPv6 connectivity: no route to {s}", .{target}) catch "This probe has no IPv6 connectivity"
        else
            std.fmt.bufPrint(&buf, "This probe has no route to {s}", .{target}) catch "This probe has no route to the target";
        sendTestErrorEx(test_id, reason, true);
        return;
    }

    const proto = protocol orelse "icmp";
    const ft = first_ttl orelse 1;
    const mt = max_ttl orelse 30;

    const is_ipv6 = addr.any.family == std.posix.AF.INET6;

    if (@import("builtin").os.tag == .windows) {
        // All Windows MTR backends support IPv6: ICMP via Icmp6CreateFile/
        // Icmp6SendEcho2 (runWindowsMtrIcmp6), UDP/TCP via IPv6 probe sockets
        // with IPV6_UNICAST_HOPS plus a raw ICMPv6 capture socket
        // (runWindowsMtrUdp6/runWindowsMtrTcp6).
        if (std.mem.eql(u8, proto, "icmp")) {
            if (is_ipv6) {
                runWindowsMtrIcmp6(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runWindowsMtr(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else if (std.mem.eql(u8, proto, "udp")) {
            const p = port orelse 33434;
            if (is_ipv6) {
                runWindowsMtrUdp6(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runWindowsMtrUdp(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else if (std.mem.eql(u8, proto, "tcp")) {
            const p = port orelse 80;
            if (is_ipv6) {
                runWindowsMtrTcp6(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runWindowsMtrTcp(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else {
            std.log.warn("MTR protocol {s} not yet implemented on Windows, falling back to ICMP", .{proto});
            if (is_ipv6) {
                runWindowsMtrIcmp6(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runWindowsMtr(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        }
    } else {
        if (std.mem.eql(u8, proto, "icmp")) {
            if (is_ipv6) {
                runLinuxMtrIcmp6(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runLinuxMtr(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else if (std.mem.eql(u8, proto, "udp")) {
            const p = port orelse 33434;
            if (is_ipv6) {
                runLinuxMtrUdp6(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runLinuxMtrUdp(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else if (std.mem.eql(u8, proto, "tcp")) {
            const p = port orelse 80;
            if (is_ipv6) {
                runLinuxMtrTcp6(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runLinuxMtrTcp(pa, test_id, addr, p, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        } else {
            std.log.warn("MTR protocol {s} not yet implemented on Linux, falling back to ICMP", .{proto});
            if (is_ipv6) {
                runLinuxMtrIcmp6(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            } else {
                runLinuxMtr(pa, test_id, addr, no_dns, ft, mt, counts, interval_sec, resumed);
            }
        }
    }
}

// ------------------------------------------------------------------
// Reverse DNS
// ------------------------------------------------------------------

// PtrCache.resolveMissing() spawns this on a detached thread and waits up to
// PTR_RESOLVE_TIMEOUT_NS for it. getnameinfo() has no cancellation
// mechanism, so a hop whose PTR zone is slow/black-holed can still run this
// to completion in the background well after the caller has given up --
// ptrCtxRelease's refcount ensures whichever side (the timed-out caller or
// this thread finishing late) is last to touch ctx is the one that frees it,
// regardless of which happens first.
const PtrResolveCtx = struct {
    ip: []u8,
    result: ?[]u8 = null,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    refs: std.atomic.Value(u8) = std.atomic.Value(u8).init(2),
};

fn ptrCtxRelease(ctx: *PtrResolveCtx, free_result: bool) void {
    if (ctx.refs.fetchSub(1, .acq_rel) == 1) {
        if (free_result) {
            if (ctx.result) |r| std.heap.page_allocator.free(r);
        }
        std.heap.page_allocator.free(ctx.ip);
        std.heap.page_allocator.destroy(ctx);
    }
}

fn resolvePtrThread(ctx: *PtrResolveCtx) void {
    const result = resolvePtrBlocking(ctx.ip);
    ctx.result = result;
    ctx.done.store(true, .release);
    ptrCtxRelease(ctx, true);
}

const PTR_RESOLVE_TIMEOUT_NS: u64 = 2 * std.time.ns_per_s;
const PTR_RESOLVE_POLL_NS: u64 = 20 * std.time.ns_per_ms;

fn resolvePtrBlocking(ip: []const u8) ?[]u8 {
    if (std.net.Address.parseIp4(ip, 0)) |addr| {
        if (@import("builtin").os.tag == .linux) {
            var sa = std.posix.sockaddr.in{
                .family = std.posix.AF.INET,
                .port = 0,
                .addr = addr.in.sa.addr,
                .zero = [_]u8{0} ** 8,
            };
            var hostbuf: [256]u8 = undefined;
            var servbuf: [256]u8 = undefined;
            const rc = std.c.getnameinfo(
                @ptrCast(&sa),
                @sizeOf(std.posix.sockaddr.in),
                &hostbuf,
                256,
                &servbuf,
                256,
                .{},
            );
            if (@intFromEnum(rc) != 0) return null;
            const hostlen = std.mem.len(@as([*c]u8, &hostbuf));
            if (hostlen == 0) return null;
            return std.fmt.allocPrint(std.heap.page_allocator, "{s}", .{hostbuf[0..hostlen]}) catch null;
        }
        if (@import("builtin").os.tag == .windows) {
            var sa = ws2_32.sockaddr.in{
                .family = ws2_32.AF.INET,
                .port = 0,
                .addr = addr.in.sa.addr,
                .zero = [_]u8{0} ** 8,
            };
            var hostbuf: [ws2_32.NI_MAXHOST]u8 = undefined;
            const rc = ws2_32.getnameinfo(
                @ptrCast(&sa),
                @sizeOf(ws2_32.sockaddr.in),
                &hostbuf,
                ws2_32.NI_MAXHOST,
                null,
                0,
                0,
            );
            if (rc != 0) return null;
            const hostlen = std.mem.len(@as([*c]u8, &hostbuf));
            if (hostlen == 0) return null;
            return std.fmt.allocPrint(std.heap.page_allocator, "{s}", .{hostbuf[0..hostlen]}) catch null;
        }
        return null;
    } else |_| {}

    // Not an IPv4 literal -- try IPv6. This previously fell straight through
    // to `return null` (parseIp4 on an IPv6 string always fails), which is
    // why reverse-DNS/PTR hostnames never appeared for IPv6 MTR hops even
    // with no_dns=false, even though the underlying getnameinfo mechanism
    // works fine for IPv6 -- it just needs a sockaddr_in6, not sockaddr_in.
    const addr6 = std.net.Address.parseIp6(ip, 0) catch return null;
    if (@import("builtin").os.tag == .linux) {
        var sa = addr6.in6.sa;
        sa.port = 0;
        var hostbuf: [256]u8 = undefined;
        var servbuf: [256]u8 = undefined;
        const rc = std.c.getnameinfo(
            @ptrCast(&sa),
            @sizeOf(std.posix.sockaddr.in6),
            &hostbuf,
            256,
            &servbuf,
            256,
            .{},
        );
        if (@intFromEnum(rc) != 0) return null;
        const hostlen = std.mem.len(@as([*c]u8, &hostbuf));
        if (hostlen == 0) return null;
        return std.fmt.allocPrint(std.heap.page_allocator, "{s}", .{hostbuf[0..hostlen]}) catch null;
    }
    if (@import("builtin").os.tag == .windows) {
        var sa = ws2_32.sockaddr.in6{
            .family = ws2_32.AF.INET6,
            .port = 0,
            .flowinfo = 0,
            .addr = addr6.in6.sa.addr,
            .scope_id = 0,
        };
        var hostbuf: [ws2_32.NI_MAXHOST]u8 = undefined;
        const rc = ws2_32.getnameinfo(
            @ptrCast(&sa),
            @sizeOf(ws2_32.sockaddr.in6),
            &hostbuf,
            ws2_32.NI_MAXHOST,
            null,
            0,
            0,
        );
        if (rc != 0) return null;
        const hostlen = std.mem.len(@as([*c]u8, &hostbuf));
        if (hostlen == 0) return null;
        return std.fmt.allocPrint(std.heap.page_allocator, "{s}", .{hostbuf[0..hostlen]}) catch null;
    }
    return null;
}

// ------------------------------------------------------------------
// Linux MTR (raw ICMP socket)
// ------------------------------------------------------------------
fn pollRecvfrom(sock: std.posix.socket_t, buf: []u8, from_addr: *std.posix.sockaddr, from_len: *std.posix.socklen_t, timeout_ms: i32, start_ms: i64) !usize {
    const elapsed = std.time.milliTimestamp() - start_ms;
    if (elapsed >= timeout_ms) return error.WouldBlock;
    var pfds = [_]std.posix.pollfd{
        .{
            .fd = sock,
            .events = std.os.linux.POLL.IN,
            .revents = 0,
        },
    };
    const remaining = timeout_ms - @as(i32, @intCast(elapsed));
    if (remaining <= 0) return error.WouldBlock;
    const ready = std.posix.poll(&pfds, remaining) catch return error.WouldBlock;
    if (ready == 0) return error.WouldBlock;
    return std.posix.recvfrom(sock, buf, std.posix.MSG.DONTWAIT, from_addr, from_len);
}

// Raw ICMP socket. our_id is random per run: the unbound raw socket sees
// every ICMP reply reaching this host, so a shared id would let concurrent
// ICMP MTR tests take each other's replies.
fn runLinuxMtr(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMP) catch |err| {
        std.log.err("MTR socket error: {any}", .{err});
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    var b = LinuxIcmpBackend(false){ .sock = sock, .addr = addr, .our_id = std.crypto.random.int(u16) };
    runParallelCycles(LinuxIcmpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Linux MTR ICMPv6 (raw socket). ICMP MTR previously only ever opened an
// AF_INET/IPPROTO.ICMP socket regardless of the resolved target's address
// family: for an IPv6 target, every sendto() through that mismatched IPv4
// socket failed silently (caught and logged, then `continue`d), so every
// cycle produced zero hops. Structured as its own function (mirroring the
// existing per-protocol/per-OS duplication in this file) rather than
// threading family checks through runLinuxMtr, because raw ICMPv6 sockets on
// Linux behave differently enough from raw ICMPv4 ones to make a shared
// implementation more error-prone than clarifying: notably, received
// datagrams do NOT include the IPv6 header (unlike IPv4 raw sockets, which
// always prepend it), and the ICMPv6 checksum is computed by the kernel
// rather than by us.
// ------------------------------------------------------------------
fn runLinuxMtrIcmp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET6, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMPV6) catch |err| {
        std.log.err("MTR IPv6 socket error: {any}", .{err});
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    var b = LinuxIcmpBackend(true){ .sock = sock, .addr = addr, .our_id = std.crypto.random.int(u16) };
    runParallelCycles(LinuxIcmpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Linux MTR UDP (raw ICMP socket for receiving errors)
// ------------------------------------------------------------------
fn runLinuxMtrUdp(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMP) catch |err| {
        std.log.err("MTR ICMP socket error: {any}", .{err});
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = LinuxUdpBackend(false){ .icmp_sock = sock, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(LinuxUdpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Linux MTR TCP (normal TCP socket + raw ICMP socket)
// ------------------------------------------------------------------
/// True once the kernel has sent the SYN of this probe socket more than once
/// (tcp_info.tcpi_total_retrans, offset 100). The first SYN goes unanswered
/// (often a router rate-limiting its ICMP errors) and the copy sent after the
/// retransmission timeout (1 s, then 3 s) is answered: timing that reply from
/// the first send would report one or three seconds of latency that the path
/// does not have, so such a probe counts as lost, as an unanswered ICMP or
/// UDP probe would.
fn linuxSynRetransmitted(sock: std.posix.socket_t) bool {
    var info: [104]u8 = [_]u8{0} ** 104;
    var len: std.posix.socklen_t = info.len;
    const rc = std.posix.system.getsockopt(sock, std.posix.IPPROTO.TCP, std.os.linux.TCP.INFO, &info, &len);
    if (rc != 0 or len < 104) return false;
    return info[2] != 0 or std.mem.readInt(u32, info[100..104], .little) != 0;
}

fn getTcpSoError(sock: std.posix.socket_t) i32 {
    var so_error: i32 = 0;
    var optlen: std.posix.socklen_t = @sizeOf(i32);
    const rc = std.c.getsockopt(@intCast(sock), std.posix.SOL.SOCKET, std.posix.SO.ERROR, @ptrCast(&so_error), &optlen);
    if (rc != 0) return -1;
    return so_error;
}

fn runLinuxMtrTcp(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMP) catch |err| {
        std.log.err("MTR TCP ICMP socket error: {any}", .{err});
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = LinuxTcpBackend(false){ .icmp_sock = sock, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(LinuxTcpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Shared ICMPv6 error parsing (Linux raw ICMPv6 + Windows raw ICMPv6)
// ------------------------------------------------------------------
// Raw ICMPv6 sockets on BOTH Linux and Windows deliver datagrams starting
// directly at the ICMPv6 header (the IPv6 header is never included, unlike
// IPv4 raw sockets which always prepend it). An ICMPv6 error message embeds
// the invoking packet after an 8-byte ICMPv6 header: the original IPv6
// header (fixed 40 bytes -- our own probes never carry extension headers)
// followed by the original L4 (UDP/TCP) header.
//
// ICMPv6 type numbers differ from ICMPv4:
//   Destination Unreachable = 1 (code 4 = port unreachable -> target reached
//   for UDP probes), Time Exceeded = 3 (code 0 = hop limit exceeded).
const Icmp6ErrorInfo = struct {
    icmp_type: u8,
    icmp_code: u8,
    orig_proto: u8,
    orig_src_port: u16,
    orig_dst_port: u16,
    orig_seq: ?u16, // first two payload bytes after the embedded UDP header
};

fn parseIcmp6Error(buf: []const u8) ?Icmp6ErrorInfo {
    const l4 = 8 + 40; // ICMPv6 error header + embedded IPv6 header
    if (buf.len < l4 + 8) return null; // need at least the embedded L4 header
    const icmp_type = buf[0];
    if (icmp_type != 1 and icmp_type != 3) return null;
    const orig_proto = buf[8 + 6]; // Next Header field of the embedded IPv6 header
    const orig_src_port = std.mem.bigToNative(u16, std.mem.bytesToValue(u16, buf[l4 .. l4 + 2]));
    const orig_dst_port = std.mem.bigToNative(u16, std.mem.bytesToValue(u16, buf[l4 + 2 .. l4 + 4]));
    var orig_seq: ?u16 = null;
    if (buf.len >= l4 + 8 + 2) {
        orig_seq = std.mem.bigToNative(u16, std.mem.bytesToValue(u16, buf[l4 + 8 .. l4 + 10]));
    }
    return .{
        .icmp_type = icmp_type,
        .icmp_code = buf[1],
        .orig_proto = orig_proto,
        .orig_src_port = orig_src_port,
        .orig_dst_port = orig_dst_port,
        .orig_seq = orig_seq,
    };
}

fn sameIpv6(a: [16]u8, b: [16]u8) bool {
    return std.mem.eql(u8, &a, &b);
}

// Extract the port from a sockaddr written by getsockname into a
// storage-sized buffer. sockaddr_in and sockaddr_in6 both keep the port in
// network byte order at offset 2.
fn portFromSockaddrStorage(storage: *const std.posix.sockaddr.storage) u16 {
    const bytes = std.mem.asBytes(storage);
    return std.mem.bigToNative(u16, std.mem.bytesToValue(u16, bytes[2..4]));
}

// ------------------------------------------------------------------
// Linux MTR UDP over IPv6 (raw ICMPv6 socket for receiving errors)
// ------------------------------------------------------------------
fn runLinuxMtrUdp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET6, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMPV6) catch |err| {
        std.log.err("MTR UDP6 ICMPv6 socket error: {any}", .{err});
        sendTestError(test_id, "ICMPv6 raw socket creation failed");
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = LinuxUdpBackend(true){ .icmp_sock = sock, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(LinuxUdpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Linux MTR TCP over IPv6 (TCP socket + raw ICMPv6 socket)
// ------------------------------------------------------------------
fn runLinuxMtrTcp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const sock = std.posix.socket(std.posix.AF.INET6, std.posix.SOCK.RAW | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.ICMPV6) catch |err| {
        std.log.err("MTR TCP6 ICMPv6 socket error: {any}", .{err});
        sendTestError(test_id, "ICMPv6 raw socket creation failed");
        return;
    };
    defer std.posix.close(sock);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = LinuxTcpBackend(true){ .icmp_sock = sock, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(LinuxTcpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Windows MTR via IcmpSendEcho (iphlpapi.dll)
// ------------------------------------------------------------------
const win = std.os.windows;

// iphlpapi bindings
extern "iphlpapi" fn IcmpCreateFile() callconv(.winapi) win.HANDLE;
extern "iphlpapi" fn IcmpCloseHandle(IcmpHandle: win.HANDLE) callconv(.winapi) win.BOOL;
extern "iphlpapi" fn IcmpSendEcho(
    IcmpHandle: win.HANDLE,
    DestinationAddress: u32,
    RequestData: ?*const anyopaque,
    RequestSize: u16,
    RequestOptions: ?*const anyopaque,
    ReplyBuffer: ?*anyopaque,
    ReplySize: u32,
    Timeout: u32,
) callconv(.winapi) u32;

const IP_OPTION_INFORMATION = extern struct {
    Ttl: u8,
    Tos: u8,
    Flags: u8,
    OptionsSize: u8,
    OptionsData: ?[*]u8,
};

const ICMP_ECHO_REPLY = extern struct {
    Address: u32,
    Status: u32,
    RoundTripTime: u32,
    DataSize: u16,
    Reserved: u16,
    Data: ?*anyopaque,
    Options: IP_OPTION_INFORMATION,
};

// IPv6 ICMP echo via iphlpapi (the v6 counterparts of IcmpCreateFile/
// IcmpSendEcho). Icmp6SendEcho2 with Event/ApcRoutine null is synchronous,
// exactly like IcmpSendEcho, and IP_OPTION_INFORMATION.Ttl acts as the IPv6
// hop limit, so the per-hop probing model is identical to the IPv4 path.
extern "iphlpapi" fn Icmp6CreateFile() callconv(.winapi) win.HANDLE;
extern "iphlpapi" fn Icmp6SendEcho2(
    IcmpHandle: win.HANDLE,
    Event: ?win.HANDLE,
    ApcRoutine: ?*anyopaque,
    ApcContext: ?*anyopaque,
    SourceAddress: *const anyopaque, // sockaddr_in6
    DestinationAddress: *const anyopaque, // sockaddr_in6
    RequestData: ?*const anyopaque,
    RequestSize: u16,
    RequestOptions: ?*const IP_OPTION_INFORMATION,
    ReplyBuffer: ?*anyopaque,
    ReplySize: u32,
    Timeout: u32,
) callconv(.winapi) u32;

// Mirrors the Windows SDK's IPV6_ADDRESS_EX, which is declared inside
// #include <pshpack1.h> (1-byte packed, 26 bytes total) -- hence align(1) on
// every field. Getting this layout wrong silently misparses every reply.
const IPV6_ADDRESS_EX = extern struct {
    sin6_port: u16 align(1),
    sin6_flowinfo: u32 align(1),
    sin6_addr: [16]u8 align(1),
    sin6_scope_id: u32 align(1),
};

// ICMPV6_ECHO_REPLY itself is NOT packed in the SDK, so Status is padded to
// the next 4-byte boundary after the 26-byte Address (offset 28).
const ICMPV6_ECHO_REPLY = extern struct {
    Address: IPV6_ADDRESS_EX,
    Status: u32,
    RoundTripTime: u32,
};

const ws2_32 = win.ws2_32;
const WSA_SOCKET = ws2_32.SOCKET;
const WSA_INVALID_SOCKET = ws2_32.INVALID_SOCKET;
const WSA_SOCKET_ERROR = ws2_32.SOCKET_ERROR;
const WSA_AF_INET = ws2_32.AF.INET;
const WSA_SOCK_RAW = ws2_32.SOCK.RAW;
const WSA_SOCK_DGRAM = ws2_32.SOCK.DGRAM;
const WSA_SOCK_STREAM = ws2_32.SOCK.STREAM;
const WSA_IPPROTO_ICMP = ws2_32.IPPROTO.ICMP;
const WSA_IPPROTO_IP = ws2_32.IPPROTO.IP;
const WSA_IPPROTO_TCP = ws2_32.IPPROTO.TCP;
const WSA_IP_TTL = 4;
const WSA_SOL_SOCKET = 0xFFFF;
const WSA_SO_ERROR = 0x1007;
const WSA_SO_REUSEADDR = 4;
const WSA_SO_LINGER = 0x0080;
const SIO_RCVALL = 0x98000001;
const RCVALL_ON: u32 = 1;

extern "ws2_32" fn WSAIoctl(
    s: WSA_SOCKET,
    dwIoControlCode: u32,
    lpvInBuffer: ?*anyopaque,
    cbInBuffer: u32,
    lpvOutBuffer: ?*anyopaque,
    cbOutBuffer: u32,
    lpcbBytesReturned: *u32,
    lpOverlapped: ?*anyopaque,
    lpCompletionRoutine: ?*anyopaque,
) callconv(.winapi) i32;

fn winsockError() i32 {
    return @intFromEnum(ws2_32.WSAGetLastError());
}

extern "kernel32" fn SetHandleInformation(hObject: *anyopaque, dwMask: u32, dwFlags: u32) callconv(.winapi) i32;
const WIN_HANDLE_FLAG_INHERIT: u32 = 1;

/// A Winsock socket that child processes do not inherit. Windows starts
/// iperf3 with handle inheritance on; an inherited MTR socket stays open in
/// iperf3 after the probe closes it (an inherited TCP probe keeps resending
/// its SYN, an inherited fixed port blocks the next cycle).
fn winSocket(af: i32, sock_type: i32, protocol: i32) WSA_SOCKET {
    const sock = ws2_32.socket(af, sock_type, protocol);
    if (sock != WSA_INVALID_SOCKET) _ = SetHandleInformation(@ptrCast(sock), WIN_HANDLE_FLAG_INHERIT, 0);
    return sock;
}

fn closeWindowsSocket(s: WSA_SOCKET) void {
    _ = ws2_32.closesocket(s);
}

fn setWindowsSocketNonBlocking(s: WSA_SOCKET) bool {
    var mode: u32 = 1;
    return ws2_32.ioctlsocket(s, ws2_32.FIONBIO, &mode) != WSA_SOCKET_ERROR;
}

fn setWindowsSocketInt(s: WSA_SOCKET, level: i32, optname: i32, value: i32) bool {
    var val = value;
    return ws2_32.setsockopt(s, level, optname, @ptrCast(&val), @sizeOf(i32)) != WSA_SOCKET_ERROR;
}

/// Bind a TCP probe socket to a fixed local port; when it is taken the
/// connect picks an ephemeral one as before.
fn bindWindowsTcpPort(sock: WSA_SOCKET, v6: bool, port: u16) void {
    const any = (if (v6) std.net.Address.parseIp6("::", 0) else std.net.Address.parseIp4("0.0.0.0", 0)) catch return;
    const a = WinSockaddr.init(v6, any, port);
    _ = ws2_32.bind(sock, a.ptr(), a.len());
}

fn getWindowsSocketInt(s: WSA_SOCKET, level: i32, optname: i32) i32 {
    var val: i32 = 0;
    var len: i32 = @sizeOf(i32);
    if (ws2_32.getsockopt(s, level, optname, @ptrCast(&val), &len) == WSA_SOCKET_ERROR) return -1;
    return val;
}

fn getWindowsLocalPort(s: WSA_SOCKET) u16 {
    var addr: ws2_32.sockaddr.in = undefined;
    var len: i32 = @sizeOf(ws2_32.sockaddr.in);
    if (ws2_32.getsockname(s, @ptrCast(&addr), &len) == WSA_SOCKET_ERROR) return 0;
    return ws2_32.ntohs(addr.port);
}

fn windowsSockaddrFromAddress(addr: std.net.Address) ws2_32.sockaddr.in {
    return .{
        .family = WSA_AF_INET,
        .port = ws2_32.htons(addr.in.sa.port),
        .addr = @bitCast(addr.in.sa.addr),
        .zero = [_]u8{0} ** 8,
    };
}

fn windowsFdSetZero(set: *ws2_32.fd_set) void {
    set.fd_count = 0;
}

fn windowsFdSetAdd(set: *ws2_32.fd_set, s: WSA_SOCKET) void {
    if (set.fd_count < ws2_32.FD_SETSIZE) {
        set.fd_array[set.fd_count] = s;
        set.fd_count += 1;
    }
}

fn windowsFdSetIsSet(set: *const ws2_32.fd_set, s: WSA_SOCKET) bool {
    for (set.fd_array[0..set.fd_count]) |fd| {
        if (fd == s) return true;
    }
    return false;
}

fn formatWindowsIp(pa: std.mem.Allocator, ip: u32) ?[]u8 {
    return std.fmt.allocPrint(pa, "{d}.{d}.{d}.{d}", .{
        (ip >> 0) & 0xFF,
        (ip >> 8) & 0xFF,
        (ip >> 16) & 0xFF,
        (ip >> 24) & 0xFF,
    }) catch null;
}

// g_generations owns its own keys (duped on first insert); entries are
// removed by unregisterActiveTest when a run ends, so the map doesn't grow
// without bound. Shared by registerActiveTest (a new run claiming the next
// generation) and stopInternal's restart path (pre-bumping the counter
// before the old run's g_running entry is even removed -- see
// stopForRestart).
fn nextGenerationLocked(test_id: []const u8) u64 {
    if (g_generations.getEntry(test_id)) |e| {
        e.value_ptr.* += 1;
        return e.value_ptr.*;
    }
    const gen_key = g_allocator.dupe(u8, test_id) catch return 1;
    g_generations.put(gen_key, 1) catch {
        g_allocator.free(gen_key);
    };
    return 1;
}

fn registerActiveTest(test_id: []const u8) ?u64 {
    const id_copy = g_allocator.dupe(u8, test_id) catch return null;
    g_mutex.lock();
    // A run of the same test still registered (two starts sent close
    // together, the second before the first run had registered): the newer
    // run replaces it, so only one run reports under the test's id.
    var i: usize = 0;
    while (i < g_running.items.len) {
        const it = g_running.items[i];
        if (std.mem.eql(u8, it.id, test_id)) {
            std.log.warn("MTR {s}: a newer run replaces one still running", .{test_id});
            _ = g_running.orderedRemove(i);
            g_allocator.free(it.id);
            continue;
        }
        i += 1;
    }
    const generation = nextGenerationLocked(test_id);
    g_running.append(g_allocator, .{ .id = id_copy, .active = true, .generation = generation }) catch {
        g_mutex.unlock();
        g_allocator.free(id_copy);
        return null;
    };
    g_mutex.unlock();
    return generation;
}

fn unregisterActiveTest(test_id: []const u8, generation: u64) void {
    g_mutex.lock();
    for (g_running.items, 0..) |it, i| {
        if (std.mem.eql(u8, it.id, test_id) and it.generation == generation) {
            _ = g_running.orderedRemove(i);
            g_allocator.free(it.id);
            break;
        }
    }
    // Drop our generation entry unless a newer run of the same test_id has
    // already bumped it (stop -> restart overlap), keeping g_generations bounded.
    if (g_generations.getEntry(test_id)) |gentry| {
        if (gentry.value_ptr.* == generation) {
            const gkey = gentry.key_ptr.*;
            _ = g_generations.remove(test_id);
            g_allocator.free(gkey);
        }
    }
    g_mutex.unlock();
}

fn initHopState(pa: std.mem.Allocator, max_ttl: u8, hop_ips: *std.ArrayList(?[]u8), hop_latencies: *std.ArrayList(std.ArrayList(u64)), hop_sent: *std.ArrayList(u32), hop_reached: *std.ArrayList(bool)) !void {
    for (0..@as(usize, max_ttl) + 1) |_| {
        try hop_ips.append(pa, null);
        try hop_latencies.append(pa, std.ArrayList(u64){});
        try hop_sent.append(pa, 0);
        try hop_reached.append(pa, false);
    }
}

fn drainWindowsIcmpSocket(sock: WSA_SOCKET) void {
    var drain_buf: [512]u8 = undefined;
    var drain_from: ws2_32.sockaddr.in = undefined;
    var drain_from_len: i32 = @sizeOf(ws2_32.sockaddr.in);
    while (true) {
        const n = ws2_32.recvfrom(sock, &drain_buf, drain_buf.len, 0, @ptrCast(&drain_from), &drain_from_len);
        if (n == WSA_SOCKET_ERROR or n <= 0) break;
    }
}

fn getWindowsLocalAddressForTarget(target: std.net.Address) ?ws2_32.sockaddr.in {
    const probe_sock = winSocket(WSA_AF_INET, WSA_SOCK_DGRAM, ws2_32.IPPROTO.UDP);
    if (probe_sock == WSA_INVALID_SOCKET) return null;
    defer closeWindowsSocket(probe_sock);

    var target_addr = windowsSockaddrFromAddress(target);
    target_addr.port = ws2_32.htons(33434);
    if (ws2_32.connect(probe_sock, @ptrCast(&target_addr), @sizeOf(ws2_32.sockaddr.in)) == WSA_SOCKET_ERROR) return null;

    var local_addr: ws2_32.sockaddr.in = undefined;
    var local_len: i32 = @sizeOf(ws2_32.sockaddr.in);
    if (ws2_32.getsockname(probe_sock, @ptrCast(&local_addr), &local_len) == WSA_SOCKET_ERROR) return null;
    local_addr.port = 0;
    return local_addr;
}

fn createWindowsIpCaptureSocket(target: std.net.Address) ?WSA_SOCKET {
    var local_addr = getWindowsLocalAddressForTarget(target) orelse {
        std.log.err("Windows packet capture could not determine local IPv4 address", .{});
        return null;
    };

    const capture_sock = winSocket(WSA_AF_INET, WSA_SOCK_RAW, WSA_IPPROTO_IP);
    if (capture_sock == WSA_INVALID_SOCKET) {
        std.log.err("Windows packet capture raw IP socket error: {d}", .{winsockError()});
        return null;
    }

    if (ws2_32.bind(capture_sock, @ptrCast(&local_addr), @sizeOf(ws2_32.sockaddr.in)) == WSA_SOCKET_ERROR) {
        std.log.err("Windows packet capture bind error: {d}", .{winsockError()});
        closeWindowsSocket(capture_sock);
        return null;
    }

    var in_value: u32 = RCVALL_ON;
    var bytes_returned: u32 = 0;
    if (WSAIoctl(
        capture_sock,
        SIO_RCVALL,
        &in_value,
        @sizeOf(u32),
        null,
        0,
        &bytes_returned,
        null,
        null,
    ) == WSA_SOCKET_ERROR) {
        std.log.err("Windows packet capture SIO_RCVALL error: {d}", .{winsockError()});
        closeWindowsSocket(capture_sock);
        return null;
    }

    if (!setWindowsSocketNonBlocking(capture_sock)) {
        std.log.err("Windows packet capture failed to set non-blocking mode", .{});
        closeWindowsSocket(capture_sock);
        return null;
    }

    return capture_sock;
}

// Windows TCP/UDP MTR both depend on a raw IP capture socket (SIO_RCVALL)
// to see inbound ICMPv4 Time Exceeded (type 11)/Destination Unreachable
// (type 3) replies -- which Windows Firewall drops by default unless the
// installer's four "Linknesis Allow ICMPv4/ICMPv6 ..." inbound rules exist
// (see probe/install-windows.nsi, probe/install-windows.ps1). If those
// rules are missing (never created, removed by an OS upgrade/reset, or
// blocked by third-party security software), every hop silently times out
// at the full per-hop budget instead of erroring -- a real test found this
// live on a Windows 10 probe that had been in-place upgraded to Windows 11
// (rules present before the upgrade, gone after, since a probe that only
// self-updates its binary never re-runs the installer that creates them).
// A cycle can still nominally "complete" for TCP (the final hop resolves
// directly via the TCP connect() handshake itself, without needing capture
// at all) but every hop before the target still burns the full timeout, and
// UDP has no equivalent fallback (detecting the target at all requires
// capturing its own Destination-Unreachable reply) so it can look
// completely stuck. Since a real multi-hop path essentially always
// produces at least one captured ICMP reply somewhere along the way, zero
// captures across an entire test with more than one hop in range is a
// strong, low-risk signal worth logging clearly rather than only ever
// surfacing as "this took a very long time" with no explanation.
fn logIcmpCaptureHealthWarning(test_id: []const u8, protocol: []const u8, first_ttl: u8, max_ttl: u8) void {
    std.log.warn(
        "MTR {s} Windows test_id={s}: raw ICMP capture socket received zero Time " ++
            "Exceeded/Destination Unreachable replies across the whole test (hops {d}-{d}). " ++
            "This almost always means the required inbound Windows Firewall rules are " ++
            "missing or blocked -- 'Linknesis Allow ICMPv4 Time Exceeded'/'Linknesis Allow " ++
            "ICMPv4 Destination Unreachable' (plus the ICMPv6 equivalents). Re-run the " ++
            "probe installer as Administrator to recreate them, or check Windows Defender " ++
            "Firewall (or a Windows feature upgrade may have reset custom inbound rules).",
        .{ protocol, test_id, first_ttl, max_ttl },
    );
}

// Windows only. Called once at probe startup (see main.zig, on a detached
// thread so it never delays the WSS connection) to self-heal the four
// inbound Windows Firewall rules TCP/UDP MTR depends on, plus the inbound
// allow rules for linknesis-probe.exe and iperf3.exe. The installer creates
// them too (probe/ensure-mtr-firewall-
// rules.ps1, probe/install-windows.ps1) -- but they can go missing even on
// an already-working install (an in-place Windows 10->11 upgrade resets
// them), and a probe that only ever self-updates its binary
// would otherwise stay broken until someone noticed and manually
// reinstalled. The probe process already runs elevated (see this project's
// requireAdministrator manifest), so it can recreate the rules itself.
// The whole check+create+verify script is embedded here rather than shipped
// as a separate .ps1 file specifically so it travels with the binary and
// survives a binary-only self-update -- unlike every other install-time-only
// asset.
pub fn ensureWindowsMtrFirewallRules() void {
    if (@import("builtin").os.tag != .windows) return;

    const script =
        \\$ErrorActionPreference = 'Stop'
        \\function Ensure($name, $type, $proto) {
        \\  if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { Write-Output "OK:$name"; return }
        \\  try {
        \\    New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol $proto -IcmpType $type -Action Allow -Profile Any -ErrorAction Stop | Out-Null
        \\  } catch {
        \\    Write-Output "FAILCREATE:$name : $($_.Exception.Message)"
        \\    return
        \\  }
        \\  if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { Write-Output "CREATED:$name" } else { Write-Output "FAILVERIFY:$name" }
        \\}
        \\Ensure 'Linknesis Allow ICMPv4 Time Exceeded' 11 'ICMPv4'
        \\Ensure 'Linknesis Allow ICMPv4 Destination Unreachable' 3 'ICMPv4'
        \\Ensure 'Linknesis Allow ICMPv6 Time Exceeded' 3 'ICMPv6'
        \\Ensure 'Linknesis Allow ICMPv6 Destination Unreachable' 1 'ICMPv6'
        \\# Inbound allow for the probe and iperf3 themselves. Without a rule,
        \\# Windows asks the user the first time a UDP MTR runs (probe) or a
        \\# test arrives (iperf3 server); a "Cancel" there leaves Windows'
        \\# own Block rule, which stops tests toward this probe.
        \\function EnsureApp($name, $path) {
        \\  Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -eq $path } | Get-NetFirewallRule -ErrorAction SilentlyContinue |
        \\    Where-Object { $_.Name -like '*Query User*' -and $_.Action -eq 'Block' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        \\  $r = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        \\  if ($r -and @($r | Get-NetFirewallApplicationFilter | Where-Object { $_.Program -eq $path }).Count -eq @($r).Count) { Write-Output "OK:$name"; return }
        \\  if ($r) { $r | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
        \\  try {
        \\    New-NetFirewallRule -DisplayName $name -Direction Inbound -Program $path -Action Allow -Profile Any -ErrorAction Stop | Out-Null
        \\  } catch {
        \\    Write-Output "FAILCREATE:$name : $($_.Exception.Message)"
        \\    return
        \\  }
        \\  if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { Write-Output "CREATED:$name" } else { Write-Output "FAILVERIFY:$name" }
        \\}
        \\EnsureApp 'Linknesis Probe' (Join-Path $dir 'linknesis-probe.exe')
        \\EnsureApp 'Linknesis iperf3' (Join-Path $dir 'iperf3.exe')
    ;
    const dir = std.fs.selfExeDirPathAlloc(g_allocator) catch |err| {
        std.log.err("MTR firewall rule self-check: cannot find the probe's folder: {any}", .{err});
        return;
    };
    defer g_allocator.free(dir);
    const dir_quoted = std.mem.replaceOwned(u8, g_allocator, dir, "'", "''") catch return;
    defer g_allocator.free(dir_quoted);
    const full_script = std.fmt.allocPrint(g_allocator, "$dir = '{s}'\n{s}", .{ dir_quoted, script }) catch return;
    defer g_allocator.free(full_script);

    // Not std.process.Child.run(): that convenience wrapper never sets
    // create_no_window, so the console host still briefly flashes a window
    // for a console-subsystem child (powershell.exe) spawned from this
    // GUI-subsystem probe: a "-WindowStyle Hidden" CLI arg
    // alone (what this used before, and what updater.zig's downloadWithPowerShell
    // still uses) only affects PowerShell's own window state *after* the OS
    // has already created and shown the console. Build the Child manually so
    // create_no_window (wired to the real Win32 CREATE_NO_WINDOW flag) can be
    // set before spawn -- the same flag updater.zig's applyWindowsUpdate
    // already sets via a raw CreateProcessW call; this is the same fix via
    // the stdlib's own supported field instead of reimplementing CreateProcess.
    var child = std.process.Child.init(
        &[_][]const u8{ "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", full_script },
        g_allocator,
    );
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;
    child.create_no_window = true;

    child.spawn() catch |err| {
        std.log.err("MTR firewall rule self-check: failed to spawn powershell.exe: {any}", .{err});
        return;
    };

    var stdout_buf: std.ArrayList(u8) = .empty;
    defer stdout_buf.deinit(g_allocator);
    var stderr_buf: std.ArrayList(u8) = .empty;
    defer stderr_buf.deinit(g_allocator);
    child.collectOutput(g_allocator, &stdout_buf, &stderr_buf, 64 * 1024) catch |err| {
        std.log.err("MTR firewall rule self-check: failed to read powershell.exe output: {any}", .{err});
        _ = child.kill() catch {};
        return;
    };
    const term = child.wait() catch |err| {
        std.log.err("MTR firewall rule self-check: failed to wait for powershell.exe: {any}", .{err});
        return;
    };
    const stdout = stdout_buf.items;
    const stderr = stderr_buf.items;

    var any_fail = false;
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimRight(u8, raw_line, "\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "OK:")) {
            std.log.info("MTR firewall rule already present: {s}", .{line["OK:".len..]});
        } else if (std.mem.startsWith(u8, line, "CREATED:")) {
            std.log.info("MTR firewall rule created: {s}", .{line["CREATED:".len..]});
        } else {
            any_fail = true;
            std.log.err("MTR firewall rule self-heal failed: {s}", .{line});
        }
    }

    switch (term) {
        .Exited => |code| {
            if (code != 0 and !any_fail) {
                std.log.err("MTR firewall rule self-check: powershell.exe exited with code {d}: {s}", .{ code, stderr });
                any_fail = true;
            }
        },
        else => {
            std.log.err("MTR firewall rule self-check: powershell.exe terminated abnormally: {s}", .{stderr});
            any_fail = true;
        },
    }

    if (any_fail) {
        std.log.warn("One or more MTR firewall rules could not be created/verified automatically -- TCP/UDP MTR may be slow (every hop before the target will time out). Check Windows Defender Firewall, or re-run the probe installer as Administrator.", .{});
    }
}

fn runWindowsMtrUdp(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    std.log.info("MTR UDP Windows run start test_id={s} port={d} first_ttl={d} max_ttl={d} counts={d} interval={d}", .{ test_id, port, first_ttl, max_ttl, counts, interval_sec });
    const capture = createWindowsIpCaptureSocket(addr) orelse {
        sendTestError(test_id, "Windows UDP MTR packet capture failed");
        return;
    };
    defer closeWindowsSocket(capture);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = WinUdpBackend(false){ .capture = capture, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(WinUdpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
    if (!b.icmp_seen and max_ttl > first_ttl) logIcmpCaptureHealthWarning(test_id, "UDP", first_ttl, max_ttl);
}

fn runWindowsMtrTcp(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    std.log.info("MTR TCP Windows run start test_id={s} port={d} first_ttl={d} max_ttl={d} counts={d} interval={d}", .{ test_id, port, first_ttl, max_ttl, counts, interval_sec });
    const capture = createWindowsIpCaptureSocket(addr) orelse {
        sendTestError(test_id, "Windows TCP MTR packet capture failed");
        return;
    };
    defer closeWindowsSocket(capture);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = WinTcpBackend(false){ .capture = capture, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(WinTcpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
    if (!b.icmp_seen and max_ttl > first_ttl) logIcmpCaptureHealthWarning(test_id, "TCP", first_ttl, max_ttl);
}

fn runWindowsMtr(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const probe_handle = IcmpCreateFile();
    if (probe_handle == win.INVALID_HANDLE_VALUE) {
        std.log.err("MTR IcmpCreateFile failed", .{});
        return;
    }
    _ = IcmpCloseHandle(probe_handle);
    var b = WinIcmpBackend(false).create() orelse return;
    defer b.deinit();
    b.dest4 = addr.in.sa.addr; // network byte order
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    runParallelCycles(WinIcmpBackend(false), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// Windows sockaddr_in6 (ws2ipdef.h layout). Defined locally so the extern
// signature of Icmp6SendEcho2 does not depend on std's ws2_32 definitions.
const WsaSockaddrIn6 = extern struct {
    family: u16,
    port: u16,
    flowinfo: u32,
    addr: [16]u8,
    scope_id: u32,
};
const WSA_AF_INET6: u16 = 23;

fn runWindowsMtrIcmp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    const probe_handle = Icmp6CreateFile();
    if (probe_handle == win.INVALID_HANDLE_VALUE) {
        std.log.err("MTR Icmp6CreateFile failed", .{});
        sendTestError(test_id, "ICMPv6 handle creation failed");
        return;
    }
    _ = IcmpCloseHandle(probe_handle);
    var b = WinIcmpBackend(true).create() orelse return;
    defer b.deinit();
    // Source is the unspecified address (::); the stack picks the real one.
    b.src6 = .{ .family = WSA_AF_INET6, .port = 0, .flowinfo = 0, .addr = [_]u8{0} ** 16, .scope_id = 0 };
    b.dst6 = .{ .family = WSA_AF_INET6, .port = 0, .flowinfo = 0, .addr = addr.in6.sa.addr, .scope_id = addr.in6.sa.scope_id };
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    runParallelCycles(WinIcmpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
}

// ------------------------------------------------------------------
// Windows MTR UDP/TCP over IPv6 (raw ICMPv6 capture socket)
// ------------------------------------------------------------------
// Capture uses a plain AF_INET6/SOCK_RAW/IPPROTO_ICMPV6 socket bound to the
// local address. Verified on the lab Windows VM: it receives Time Exceeded /
// Destination Unreachable errors for our closed/unconnected UDP and TCP
// probes -- but ONLY when inbound ICMPv6 Type 3 (Time Exceeded) and Type 1
// (Destination Unreachable) Windows Firewall rules exist (the installer
// creates them, mirroring the ICMPv4 Type 11/3 rules the IPv4 path needs).
// Without the firewall rules the stack silently drops the errors and every
// hop times out, which is exactly what a missing-rule deployment looks like.
// Do NOT switch this to SIO_RCVALL on an IPPROTO_IPV6 socket: unlike IPv4's
// SIO_RCVALL capture, it was measured to capture nothing at all on Windows
// (not even inbound echo replies). Received datagrams start directly at the
// ICMPv6 header (Windows raw IPv6 sockets never include the IPv6 header);
// parseWindowsIcmp6Capture keeps the header-detection fallback for safety.
const WSA_IPPROTO_ICMPV6: i32 = 58;
const WSA_IPPROTO_IPV6: i32 = 41;
const WSA_IPV6_UNICAST_HOPS: i32 = 4;

fn windowsSockaddrIn6FromAddress(addr: std.net.Address, port: u16) WsaSockaddrIn6 {
    return .{
        .family = WSA_AF_INET6,
        .port = ws2_32.htons(port),
        .flowinfo = 0,
        .addr = addr.in6.sa.addr,
        .scope_id = addr.in6.sa.scope_id,
    };
}

fn getWindowsLocalPort6(s: WSA_SOCKET) u16 {
    var local: WsaSockaddrIn6 = undefined;
    var len: i32 = @sizeOf(WsaSockaddrIn6);
    if (ws2_32.getsockname(s, @ptrCast(&local), &len) == WSA_SOCKET_ERROR) return 0;
    return ws2_32.ntohs(local.port);
}

fn getWindowsLocalAddressForTarget6(target: std.net.Address) ?WsaSockaddrIn6 {
    const probe_sock = winSocket(WSA_AF_INET6, WSA_SOCK_DGRAM, ws2_32.IPPROTO.UDP);
    if (probe_sock == WSA_INVALID_SOCKET) return null;
    defer closeWindowsSocket(probe_sock);

    var target_addr = windowsSockaddrIn6FromAddress(target, 33434);
    if (ws2_32.connect(probe_sock, @ptrCast(&target_addr), @sizeOf(WsaSockaddrIn6)) == WSA_SOCKET_ERROR) return null;

    var local_addr: WsaSockaddrIn6 = undefined;
    var local_len: i32 = @sizeOf(WsaSockaddrIn6);
    if (ws2_32.getsockname(probe_sock, @ptrCast(&local_addr), &local_len) == WSA_SOCKET_ERROR) return null;
    local_addr.port = 0;
    return local_addr;
}

fn createWindowsIcmp6CaptureSocket(target: std.net.Address) ?WSA_SOCKET {
    var local_addr = getWindowsLocalAddressForTarget6(target) orelse {
        std.log.err("Windows IPv6 capture could not determine local IPv6 address", .{});
        return null;
    };

    const capture_sock = winSocket(WSA_AF_INET6, WSA_SOCK_RAW, WSA_IPPROTO_ICMPV6);
    if (capture_sock == WSA_INVALID_SOCKET) {
        std.log.err("Windows IPv6 capture raw socket error: {d}", .{winsockError()});
        return null;
    }

    // Raw sockets on Windows must be bound before they can receive.
    if (ws2_32.bind(capture_sock, @ptrCast(&local_addr), @sizeOf(WsaSockaddrIn6)) == WSA_SOCKET_ERROR) {
        std.log.err("Windows IPv6 capture bind error: {d}", .{winsockError()});
        closeWindowsSocket(capture_sock);
        return null;
    }

    if (!setWindowsSocketNonBlocking(capture_sock)) {
        std.log.err("Windows IPv6 capture failed to set non-blocking mode", .{});
        closeWindowsSocket(capture_sock);
        return null;
    }

    return capture_sock;
}

const WinIcmp6Packet = struct {
    info: Icmp6ErrorInfo,
    // Source address parsed from the captured IPv6 header when present;
    // callers fall back to recvfrom's from_addr when null.
    src: ?[16]u8,
};

// SIO_RCVALL capture may hand us either a full IPv6 datagram (header
// included) or just the payload, and it captures ALL protocols, so detect
// and filter here: an IPv6 header starts with version nibble 6 and carries
// Next Header 58 for ICMPv6.
fn parseWindowsIcmp6Capture(buf: []const u8) ?WinIcmp6Packet {
    if (buf.len >= 40 + 8 and (buf[0] >> 4) == 6) {
        if (buf[6] != 58) return null; // not ICMPv6
        const info = parseIcmp6Error(buf[40..]) orelse return null;
        var src: [16]u8 = undefined;
        @memcpy(&src, buf[8..24]);
        return .{ .info = info, .src = src };
    }
    const info = parseIcmp6Error(buf) orelse return null;
    return .{ .info = info, .src = null };
}

fn drainWindowsIcmp6Socket(sock: WSA_SOCKET) void {
    var drain_buf: [512]u8 = undefined;
    var drain_from: WsaSockaddrIn6 = undefined;
    var drain_from_len: i32 = @sizeOf(WsaSockaddrIn6);
    while (true) {
        const n = ws2_32.recvfrom(sock, &drain_buf, drain_buf.len, 0, @ptrCast(&drain_from), &drain_from_len);
        if (n == WSA_SOCKET_ERROR or n <= 0) break;
    }
}

fn runWindowsMtrUdp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    std.log.info("MTR UDP6 Windows run start test_id={s} port={d} first_ttl={d} max_ttl={d} counts={d} interval={d}", .{ test_id, port, first_ttl, max_ttl, counts, interval_sec });
    const capture = createWindowsIcmp6CaptureSocket(addr) orelse {
        sendTestError(test_id, "Windows UDP6 MTR ICMPv6 capture failed");
        return;
    };
    defer closeWindowsSocket(capture);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = WinUdpBackend(true){ .capture = capture, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(WinUdpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
    if (!b.icmp_seen and max_ttl > first_ttl) logIcmpCaptureHealthWarning(test_id, "UDP6", first_ttl, max_ttl);
}

fn runWindowsMtrTcp6(pa: std.mem.Allocator, test_id: []const u8, addr: std.net.Address, port: u16, no_dns: bool, first_ttl: u8, max_ttl: u8, counts: i64, interval_sec: i64, resumed: bool) void {
    std.log.info("MTR TCP6 Windows run start test_id={s} port={d} first_ttl={d} max_ttl={d} counts={d} interval={d}", .{ test_id, port, first_ttl, max_ttl, counts, interval_sec });
    const capture = createWindowsIcmp6CaptureSocket(addr) orelse {
        sendTestError(test_id, "Windows TCP6 MTR ICMPv6 capture failed");
        return;
    };
    defer closeWindowsSocket(capture);
    const generation = registerActiveTest(test_id) orelse return;
    defer finishRun(test_id, generation);
    const ports = reservePortBlock();
    defer releasePortBlock(ports);
    std.log.info("MTR source ports {d}-{d} test_id={s}", .{ ports.base, ports.base + max_ttl, test_id });
    var b = WinTcpBackend(true){ .capture = capture, .addr = addr, .port = port, .base_port = ports.base };
    runParallelCycles(WinTcpBackend(true), &b, pa, test_id, generation, no_dns, first_ttl, max_ttl, counts, interval_sec, resumed);
    if (!b.icmp_seen and max_ttl > first_ttl) logIcmpCaptureHealthWarning(test_id, "TCP6", first_ttl, max_ttl);
}

// sendComplete must run BEFORE unregisterActiveTest: unregister removes this
// test_id's g_generations entry, and sendComplete's isCurrentGeneration check
// reads that entry to decide whether a newer run superseded this one.
fn finishRun(test_id: []const u8, generation: u64) void {
    sendComplete(test_id, generation);
    unregisterActiveTest(test_id, generation);
}

// ------------------------------------------------------------------
// Parallel MTR cycle engine
// ------------------------------------------------------------------
// Every cycle sends one probe to every hop at once, then collects replies
// until each hop has answered or MTR_PROBE_TIMEOUT_MS has passed since the
// last probe went out. A router that never answers therefore costs one
// timeout per cycle in total, not one timeout per silent hop, and once only
// hops that have never answered in this run are still outstanding, the wait
// ends after the interval (at least a second): a 1-second MTR over a path
// with silent routers keeps a 1-second pace, while a hop that starts
// answering again (a target back after an outage) is still heard.
//
// Each backend (OS x protocol x address family) only implements how a probe
// is sent and how a reply is matched back to its probe:
//   SlotData           per-probe state (sockets, ports), default-initialisable
//   max_batch          most probes in flight at once (Windows wait/select
//                      limits); hops beyond it go out in a further batch
//   beginCycle(b)      drop stale packets
//   send(b, slot)      send the probe for slot.hop/slot.seq, set
//                      slot.start_ms; false when nothing was sent
//   poll(b, slots, ms) wait up to ms, call slot.reply() for every match
//   endCycle(b, slots) release per-probe resources
// The slots slice is indexed by hop number.

const MTR_PROBE_TIMEOUT_MS: i64 = 5000;

/// While the network is down every probe of every cycle fails to send: log
/// it at most once every 10 seconds instead of once per hop per cycle.
var g_send_err_logged_ms = std.atomic.Value(i64).init(0);
fn logSendError(err: anyerror) void {
    const now = std.time.milliTimestamp();
    const last = g_send_err_logged_ms.load(.monotonic);
    if (now - last < 10_000 and now >= last) return;
    if (g_send_err_logged_ms.cmpxchgStrong(last, now, .monotonic, .monotonic) != null) return;
    std.log.err("MTR sendto error: {any} (repeats are logged at most every 10 s)", .{err});
}

/// When a cycle stops waiting for replies, given when its last probe went
/// out. A reply lost on a hop that normally answers must not slow the test
/// down: the wait lasts until the next cycle is due, or three times the
/// recent highest reply time plus 500 ms after the last probe if that is
/// later (a slow link, e.g. satellite, still gets the time its replies need).
/// At least min_wait_ms and at most MTR_PROBE_TIMEOUT_MS after the last
/// probe. min_wait_ms is MTR_MIN_WAIT_MS, or MTR_LATE_WAIT_MS right after a
/// cycle in which the farthest hop that answers lost its reply: replies
/// arriving after the deadline are discarded, so the longer wait lets a path
/// whose delay suddenly rose past the next cycle (bufferbloat) show its real
/// delay instead of reading as 100% loss.
fn cycleDeadlineMs(cycle_start_ms: i64, last_send_ms: i64, interval_sec: i64, recent_max_rtt_ms: u64, min_wait_ms: i64) i64 {
    const rtt: i64 = @intCast(@min(recent_max_rtt_ms, 60_000));
    const next_cycle = cycle_start_ms + @max(interval_sec, 0) * 1000 - 10;
    const want = @max(next_cycle, last_send_ms + 3 * rtt + 500);
    return std.math.clamp(want, last_send_ms + min_wait_ms, last_send_ms + MTR_PROBE_TIMEOUT_MS);
}
const MTR_MIN_WAIT_MS: i64 = 500;
const MTR_LATE_WAIT_MS: i64 = 2000;

test "cycleDeadlineMs" {
    // 1-s MTR on a 50 ms path: wait until the next cycle is due.
    try std.testing.expectEqual(@as(i64, 990), cycleDeadlineMs(0, 20, 1, 50, MTR_MIN_WAIT_MS));
    // After the farthest answering hop lost its reply: at least 2 s.
    try std.testing.expectEqual(@as(i64, 2020), cycleDeadlineMs(0, 20, 1, 50, MTR_LATE_WAIT_MS));
    // A slow path gets 3 x RTT + 500 ms after the last probe.
    try std.testing.expectEqual(@as(i64, 2920), cycleDeadlineMs(0, 20, 1, 800, MTR_MIN_WAIT_MS));
    // A late batch still listens at least 500 ms.
    try std.testing.expectEqual(@as(i64, 1400), cycleDeadlineMs(0, 900, 1, 0, MTR_MIN_WAIT_MS));
    // A 10-s MTR waits at most 5 s after the last probe.
    try std.testing.expectEqual(@as(i64, 5020), cycleDeadlineMs(0, 20, 10, 50, MTR_MIN_WAIT_MS));
    try std.testing.expectEqual(@as(i64, 5020), cycleDeadlineMs(0, 20, 1, 1_000_000, MTR_MIN_WAIT_MS));
}
const MTR_WAIT_SLICE_MS: i64 = 200;

fn MtrSlot(comptime Data: type) type {
    return struct {
        hop: u16 = 0,
        seq: u16 = 0,
        start_ms: i64 = 0,
        sent: bool = false,
        done: bool = false,
        is_target: bool = false,
        // Settled without a usable reply (counted as lost, not waited for).
        lost: bool = false,
        // Not sent because nothing of this cycle could be sent (the host has
        // no network): counted as sent and lost, so the outage shows as loss.
        send_failed: bool = false,
        latency_ms: u64 = 0,
        ip: ?[]u8 = null, // page_allocator, owned by the slot until taken
        data: Data = .{},

        const Self = @This();

        /// Record a reply. Takes ownership of `ip` (freed when the slot
        /// already has its reply or was never sent).
        fn reply(self: *Self, ip: ?[]u8, is_target: bool) void {
            if (!self.sent or self.done) {
                if (ip) |x| std.heap.page_allocator.free(x);
                return;
            }
            self.done = true;
            self.is_target = is_target;
            self.latency_ms = std.math.lossyCast(u64, std.time.milliTimestamp() - self.start_ms);
            self.ip = ip;
        }

        /// Settle the probe as lost: the answer that came cannot be timed.
        fn markLost(self: *Self) void {
            if (!self.sent or self.done) return;
            self.done = true;
            self.lost = true;
        }

        fn reset(self: *Self) void {
            if (self.ip) |x| std.heap.page_allocator.free(x);
            self.ip = null;
            self.sent = false;
            self.done = false;
            self.lost = false;
            self.send_failed = false;
            self.is_target = false;
            self.latency_ms = 0;
        }
    };
}

/// Lowest hop that reached the target in this cycle, if any.
fn lowestTargetHop(comptime S: type, slots: []const S) ?u16 {
    for (slots) |s| {
        if (s.sent and s.done and s.is_target) return s.hop;
    }
    return null;
}

/// True once every probe of the batch that can still matter has its reply:
/// probes past a hop that already reached the target never will be reported.
/// Like batchSettled, but a probe to a hop that has never answered in this
/// run (two cycles or more) does not count as outstanding.
fn batchSettledButSilent(comptime S: type, batch: []const S, cutoff: ?u16, stats: *const HopStats) bool {
    for (batch) |s| {
        if (!s.sent or s.done) continue;
        if (cutoff) |c| if (s.hop > c) continue;
        if (hopIsSilent(stats, s.hop)) continue;
        return false;
    }
    return true;
}

fn hopIsSilent(stats: *const HopStats, hop: u16) bool {
    if (hop >= stats.sent.items.len or hop >= stats.latencies.items.len) return false;
    return stats.sent.items[hop] >= 2 and stats.latencies.items[hop].items.len == 0;
}

fn batchSettled(comptime S: type, batch: []const S, cutoff: ?u16) bool {
    for (batch) |s| {
        if (!s.sent or s.done) continue;
        if (cutoff) |c| if (s.hop > c) continue;
        return false;
    }
    return true;
}

/// Find the in-flight slot a sequence number belongs to. seq is
/// cycle * 256 + hop (mod 65536), so its low byte is the hop.
fn slotBySeq(comptime S: type, slots: []S, seq: u16) ?*S {
    const idx: usize = seq & 0xFF;
    if (idx >= slots.len) return null;
    const s = &slots[idx];
    if (!s.sent or s.done or s.seq != seq) return null;
    return s;
}

const HopStats = struct {
    ips: std.ArrayList(?[]u8) = .{},
    latencies: std.ArrayList(std.ArrayList(u64)) = .{},
    sent: std.ArrayList(u32) = .{},
    reached: std.ArrayList(bool) = .{},

    fn init(pa: std.mem.Allocator, max_ttl: u8) !HopStats {
        var s = HopStats{};
        errdefer s.deinit(pa);
        try initHopState(pa, max_ttl, &s.ips, &s.latencies, &s.sent, &s.reached);
        return s;
    }

    fn deinit(self: *HopStats, pa: std.mem.Allocator) void {
        for (self.ips.items) |maybe_ip| if (maybe_ip) |ip| pa.free(ip);
        self.ips.deinit(pa);
        for (self.latencies.items) |*list| list.deinit(pa);
        self.latencies.deinit(pa);
        self.sent.deinit(pa);
        self.reached.deinit(pa);
    }
};

// Reverse-DNS results per run. Hop addresses rarely change, so each address
// is looked up once (all new ones of a cycle in parallel) instead of once per
// hop per cycle; failed lookups are retried after PTR_RETRY_MS.
const PTR_RETRY_MS: i64 = 10 * 60 * 1000;
const PTR_CACHE_MAX: usize = 4096;

const PtrCache = struct {
    map: std.StringHashMap(Entry),

    const Entry = struct { host: ?[]u8, at_ms: i64 };

    fn init() PtrCache {
        return .{ .map = std.StringHashMap(Entry).init(std.heap.page_allocator) };
    }

    fn clear(self: *PtrCache) void {
        const pa = std.heap.page_allocator;
        var it = self.map.iterator();
        while (it.next()) |e| {
            pa.free(e.key_ptr.*);
            if (e.value_ptr.host) |h| pa.free(h);
        }
        self.map.clearRetainingCapacity();
    }

    fn deinit(self: *PtrCache) void {
        self.clear();
        self.map.deinit();
    }

    fn get(self: *PtrCache, ip: []const u8) ?[]const u8 {
        const e = self.map.get(ip) orelse return null;
        return e.host;
    }

    fn needsLookup(self: *PtrCache, ip: []const u8, now_ms: i64) bool {
        const e = self.map.get(ip) orelse return true;
        return e.host == null and now_ms - e.at_ms >= PTR_RETRY_MS;
    }

    /// Takes ownership of `host`.
    fn store(self: *PtrCache, ip: []const u8, host: ?[]u8, now_ms: i64) void {
        const pa = std.heap.page_allocator;
        if (self.map.getPtr(ip)) |e| {
            if (e.host) |h| pa.free(h);
            e.* = .{ .host = host, .at_ms = now_ms };
            return;
        }
        if (self.map.count() >= PTR_CACHE_MAX) self.clear();
        const key = pa.dupe(u8, ip) catch {
            if (host) |h| pa.free(h);
            return;
        };
        self.map.put(key, .{ .host = host, .at_ms = now_ms }) catch {
            pa.free(key);
            if (host) |h| pa.free(h);
        };
    }

    /// Look up every address in `ips` that is not cached yet, all at once,
    /// waiting at most PTR_RESOLVE_TIMEOUT_NS in total.
    fn resolveMissing(self: *PtrCache, ips: []const []const u8) void {
        const pa = std.heap.page_allocator;
        const now_ms = std.time.milliTimestamp();
        var ctxs: [256]*PtrResolveCtx = undefined;
        var n: usize = 0;
        outer: for (ips) |ip| {
            if (n >= ctxs.len) break;
            if (!self.needsLookup(ip, now_ms)) continue;
            for (ctxs[0..n]) |c| if (std.mem.eql(u8, c.ip, ip)) continue :outer;
            const ip_copy = pa.dupe(u8, ip) catch continue;
            const ctx = pa.create(PtrResolveCtx) catch {
                pa.free(ip_copy);
                continue;
            };
            ctx.* = .{ .ip = ip_copy };
            const thread = std.Thread.spawn(.{}, resolvePtrThread, .{ctx}) catch {
                pa.free(ip_copy);
                pa.destroy(ctx);
                continue;
            };
            thread.detach();
            ctxs[n] = ctx;
            n += 1;
        }
        if (n == 0) return;

        var waited: u64 = 0;
        while (waited < PTR_RESOLVE_TIMEOUT_NS) {
            var all_done = true;
            for (ctxs[0..n]) |c| {
                if (!c.done.load(.acquire)) {
                    all_done = false;
                    break;
                }
            }
            if (all_done) break;
            std.Thread.sleep(PTR_RESOLVE_POLL_NS);
            waited += PTR_RESOLVE_POLL_NS;
        }

        const done_ms = std.time.milliTimestamp();
        for (ctxs[0..n]) |c| {
            if (c.done.load(.acquire)) {
                self.store(c.ip, c.result, done_ms);
                ptrCtxRelease(c, false); // the cache now owns c.result
            } else {
                // Still running: cache the miss; the lookup thread frees
                // its own result whenever it finishes.
                self.store(c.ip, null, done_ms);
                ptrCtxRelease(c, true);
            }
        }
    }
};

fn sleepWhileActive(test_id: []const u8, generation: u64, until_ms: i64) void {
    while (isTestActive(test_id, generation)) {
        const left = until_ms - std.time.milliTimestamp();
        if (left <= 0) return;
        std.Thread.sleep(@as(u64, @intCast(@min(left, MTR_WAIT_SLICE_MS))) * std.time.ns_per_ms);
    }
}

fn runParallelCycles(
    comptime B: type,
    b: *B,
    pa: std.mem.Allocator,
    test_id: []const u8,
    generation: u64,
    no_dns: bool,
    first_ttl: u8,
    max_ttl: u8,
    counts: i64,
    interval_sec: i64,
    resumed: bool,
) void {
    const S = MtrSlot(B.SlotData);

    var stats = HopStats.init(pa, max_ttl) catch return;
    defer stats.deinit(pa);

    const slots = pa.alloc(S, @as(usize, max_ttl) + 1) catch return;
    for (slots) |*s| s.* = .{};
    defer {
        for (slots) |*s| s.reset();
        pa.free(slots);
    }

    var ptr_cache = PtrCache.init();
    defer ptr_cache.deinit();

    var reached_target = false;
    var first_reached_hop: u16 = 0;
    // Highest reply time of recent cycles (decays by 10% a cycle), used to
    // decide how long a lost reply is waited for.
    var recent_max_rtt_ms: u64 = 0;
    // The farthest hop that answers lost its reply in the previous cycle
    // (see cycleDeadlineMs).
    var farthest_lost = false;

    var cycle: i64 = 0;
    while (counts == 0 or cycle < counts) : (cycle += 1) {
        if (!isTestActive(test_id, generation)) break;
        const cycle_start = std.time.milliTimestamp();

        for (slots) |*s| s.reset();
        if (@hasField(B, "target_hop")) b.target_hop = if (reached_target) first_reached_hop else 0;
        b.beginCycle();

        // Once the target has answered, later cycles stop at its hop.
        const limit: u16 = if (reached_target) first_reached_hop else max_ttl;
        var aborted = false;
        var any_sent = false;
        var hop: u16 = first_ttl;
        while (hop <= limit) {
            const batch_start = hop;
            var last_send_ms: i64 = 0;
            var in_batch: usize = 0;
            while (hop <= limit and in_batch < B.max_batch) : (hop += 1) {
                in_batch += 1;
                const s = &slots[hop];
                s.hop = hop;
                s.seq = @intCast(@mod(@as(u64, @intCast(cycle)) * 256 + hop, 65536));
                if (b.send(s)) {
                    s.sent = true;
                    any_sent = true;
                    last_send_ms = s.start_ms;
                    // Read what has already arrived: on Windows a send can
                    // take tens of milliseconds, and a reply left queued
                    // until the whole batch is out would gain that much
                    // latency.
                    b.poll(slots, 0);
                }
            }
            const batch = slots[batch_start..hop];
            if (last_send_ms != 0) {
                const deadline = cycleDeadlineMs(cycle_start, last_send_ms, interval_sec, recent_max_rtt_ms, if (farthest_lost) MTR_LATE_WAIT_MS else MTR_MIN_WAIT_MS);
                // Only silent hops left: stop when the next cycle is due (but
                // listen at least 300 ms after the last probe), so a 1-second
                // MTR over silent routers keeps a 1-second pace.
                const silent_deadline = @max(last_send_ms + 300, cycle_start + @min(MTR_PROBE_TIMEOUT_MS, @max(1000, interval_sec * 1000)) - 10);
                while (true) {
                    if (!isTestActive(test_id, generation)) {
                        aborted = true;
                        break;
                    }
                    if (batchSettled(S, batch, lowestTargetHop(S, slots))) break;
                    const now = std.time.milliTimestamp();
                    if (now >= deadline) break;
                    if (now >= silent_deadline and batchSettledButSilent(S, batch, lowestTargetHop(S, slots), &stats)) break;
                    // Wake at the silent deadline too, not only every 200 ms
                    // slice, so the cycle ends on time.
                    const wake_at = if (now < silent_deadline) @min(silent_deadline, deadline) else deadline;
                    b.poll(slots, @max(1, @min(wake_at - now, MTR_WAIT_SLICE_MS)));
                }
            }
            if (aborted) break;
            // Hops past the target are never reported: skip further batches.
            if (lowestTargetHop(S, slots) != null) break;
        }
        b.endCycle(slots);
        // A stopped or superseded run sends nothing more.
        if (aborted) break;
        // Not one probe of this cycle could be sent (the network is down:
        // sendto fails with "network unreachable"). The cycle still counts,
        // as a cycle with no reply at any hop, so a network outage shows
        // in the results as loss.
        if (!any_sent) {
            var fh: u16 = first_ttl;
            while (fh <= limit) : (fh += 1) slots[fh].send_failed = true;
        }

        if (lowestTargetHop(S, slots)) |t| {
            if (!reached_target) {
                reached_target = true;
                first_reached_hop = t;
                std.log.info("MTR reached target at hop={d}", .{t});
            } else if (t < first_reached_hop) {
                // The first cycle sends every TTL at once, so the target
                // receives a burst of probes and its ICMP rate limit can drop
                // the reply of the nearest one: the target then first shows
                // up further out, and probing that far forever would send it
                // several probes per cycle (more rate-limited replies, false
                // loss). The hops past it are no longer probed or reported.
                first_reached_hop = t;
                std.log.info("MTR target is closer, now at hop={d}", .{t});
            }
        } else if (reached_target) {
            // The target's hop answered as a router (Time Exceeded): the
            // path got longer. Probe out to max_ttl again from the next
            // cycle, or the new target hop would never be found.
            const ts = &slots[first_reached_hop];
            if (ts.done and !ts.lost and !ts.is_target) {
                std.log.info("MTR path got longer (hop={d} is now a router), probing further", .{first_reached_hop});
                stats.reached.items[first_reached_hop] = false;
                reached_target = false;
                first_reached_hop = 0;
            }
        }
        const report_limit: u16 = @min(limit, if (reached_target) first_reached_hop else max_ttl);

        // Fold this cycle's probes into the running per-hop statistics.
        recent_max_rtt_ms = recent_max_rtt_ms - recent_max_rtt_ms / 10;
        var h: u16 = first_ttl;
        while (h <= report_limit) : (h += 1) {
            const s = &slots[h];
            if (!s.sent and !s.send_failed) continue;
            stats.sent.items[h] += 1;
            if (!s.done or s.lost) continue;
            if (s.ip) |ip| {
                if (stats.ips.items[h]) |old| pa.free(old);
                stats.ips.items[h] = ip;
                s.ip = null;
            }
            stats.latencies.items[h].append(pa, s.latency_ms) catch {};
            if (s.latency_ms > recent_max_rtt_ms) recent_max_rtt_ms = s.latency_ms;
            if (s.is_target) stats.reached.items[h] = true;
        }
        // Farthest hop that has answered (this cycle or before): did its
        // probe of this cycle go unanswered?
        farthest_lost = blk: {
            var fh: u16 = report_limit;
            while (fh >= first_ttl) : (fh -= 1) {
                if (stats.latencies.items[fh].items.len > 0) {
                    const fs = &slots[fh];
                    break :blk (fs.sent or fs.send_failed) and (!fs.done or fs.lost);
                }
                if (fh == 0) break;
            }
            break :blk false;
        };

        if (!no_dns) {
            var ips: [256][]const u8 = undefined;
            var n_ips: usize = 0;
            h = first_ttl;
            while (h <= report_limit) : (h += 1) {
                if (!slots[h].sent) continue;
                if (stats.ips.items[h]) |ip| {
                    ips[n_ips] = ip;
                    n_ips += 1;
                }
            }
            ptr_cache.resolveMissing(ips[0..n_ips]);
        }

        var cycle_reports = std.ArrayList([]const u8){};
        defer {
            for (cycle_reports.items) |r| pa.free(r);
            cycle_reports.deinit(pa);
        }
        h = first_ttl;
        while (h <= report_limit) : (h += 1) {
            if (!slots[h].sent and !slots[h].send_failed) continue;
            const ip = stats.ips.items[h];
            const host: ?[]const u8 = if (no_dns or ip == null) null else ptr_cache.get(ip.?);
            const hop_json = buildHopJson(pa, @intCast(h), ip, stats.latencies.items[h].items, stats.sent.items[h], host, stats.reached.items[h]) catch continue;
            cycle_reports.append(pa, hop_json) catch {
                pa.free(hop_json);
                continue;
            };
        }

        sendCycleReport(test_id, cycle_reports.items, cycle == 0 and resumed);
        maybeResetHopHistory(test_id, cycle, &stats.latencies, &stats.sent);

        // interval_sec is the time between cycle starts.
        if (interval_sec > 0 and (counts == 0 or cycle + 1 < counts)) {
            sleepWhileActive(test_id, generation, cycle_start + interval_sec * 1000);
        }
    }
}

// ------------------------------------------------------------------
// Linux backends
// ------------------------------------------------------------------
fn readBe16(buf: []const u8, off: usize) u16 {
    return @as(u16, buf[off]) << 8 | buf[off + 1];
}

fn linuxWaitReadable(fd: std.posix.socket_t, wait_ms: i64) bool {
    var pfds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.os.linux.POLL.IN, .revents = 0 }};
    const n = std.posix.poll(&pfds, @intCast(@max(0, wait_ms))) catch return false;
    return n > 0;
}

fn linuxDrain(fd: std.posix.socket_t) void {
    var buf: [1024]u8 = undefined;
    var guard: usize = 0;
    while (guard < 10000) : (guard += 1) {
        var from: std.posix.sockaddr.storage = undefined;
        var from_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
        _ = std.posix.recvfrom(fd, &buf, std.posix.MSG.DONTWAIT, @ptrCast(&from), &from_len) catch return;
    }
}

/// Read every queued packet on `fd` and hand it to `ctx.handle`.
fn linuxReadAll(fd: std.posix.socket_t, ctx: anytype, slots: anytype) void {
    var guard: usize = 0;
    while (guard < 1024) : (guard += 1) {
        var buf: [1024]u8 = undefined;
        // sockaddr_storage-sized: an IPv6 source does not fit the 16-byte
        // generic sockaddr, and a truncated address reads as garbage.
        var from: std.posix.sockaddr.storage = undefined;
        var from_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
        const n = std.posix.recvfrom(fd, &buf, std.posix.MSG.DONTWAIT, @ptrCast(&from), &from_len) catch return;
        const src = std.net.Address.initPosix(@ptrCast(&from));
        ctx.handle(slots, buf[0..n], src);
    }
}

fn setLinuxHopLimit(sock: std.posix.socket_t, v6: bool, hop: u16) bool {
    const val: i32 = hop;
    if (v6) {
        std.posix.setsockopt(sock, std.posix.SOL.IPV6, std.os.linux.IPV6.UNICAST_HOPS, std.mem.asBytes(&val)) catch return false;
    } else {
        std.posix.setsockopt(sock, std.posix.SOL.IP, 2, std.mem.asBytes(&val)) catch return false; // IP_TTL
    }
    return true;
}

fn linuxLocalPort(sock: std.posix.socket_t) u16 {
    var local: std.posix.sockaddr.storage = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    std.posix.getsockname(sock, @ptrCast(&local), &len) catch return 0;
    return portFromSockaddrStorage(&local);
}

fn sameTarget(src: std.net.Address, target: std.net.Address) bool {
    if (src.any.family != target.any.family) return false;
    if (src.any.family == std.posix.AF.INET) return src.in.sa.addr == target.in.sa.addr;
    if (src.any.family == std.posix.AF.INET6) return sameIpv6(src.in6.sa.addr, target.in6.sa.addr);
    return false;
}

/// ICMP echo over a raw socket, IPv4 or IPv6.
fn LinuxIcmpBackend(comptime v6: bool) type {
    return struct {
        sock: std.posix.socket_t,
        addr: std.net.Address,
        our_id: u16,

        pub const SlotData = struct {};
        pub const max_batch: usize = 256;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn beginCycle(self: *Self) void {
            linuxDrain(self.sock);
        }

        fn send(self: *Self, s: *S) bool {
            const payload = (if (v6)
                buildIcmp6EchoPacket(self.our_id, s.seq, &[_]u8{0} ** 32)
            else
                buildIcmpEchoPacket(self.our_id, s.seq, &[_]u8{0} ** 32)) catch return false;
            defer g_allocator.free(payload);
            if (!setLinuxHopLimit(self.sock, v6, s.hop)) return false;
            s.start_ms = std.time.milliTimestamp();
            const n = std.posix.sendto(self.sock, payload, 0, &self.addr.any, self.addr.getOsSockLen()) catch |err| {
                logSendError(err);
                return false;
            };
            return n == payload.len;
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            if (!linuxWaitReadable(self.sock, wait_ms)) return;
            linuxReadAll(self.sock, self, slots);
        }

        fn handle(self: *Self, slots: []S, pkt: []const u8, src: std.net.Address) void {
            // id+seq is the only proof a reply belongs to this run (the raw
            // socket sees every ICMP packet reaching the host), so anything
            // too short to carry them is rejected.
            var seq: u16 = undefined;
            var is_target = false;
            if (v6) {
                // Linux never includes the IPv6 header on raw ICMPv6 sockets.
                if (pkt.len < 8) return;
                if (pkt[0] == 129) { // Echo Reply
                    if (readBe16(pkt, 4) != self.our_id) return;
                    seq = readBe16(pkt, 6);
                    is_target = true;
                } else if (pkt[0] == 3) { // Time Exceeded: 8 + embedded IPv6 header (40)
                    const o: usize = 8 + 40;
                    if (pkt.len < o + 8) return;
                    if (readBe16(pkt, o + 4) != self.our_id) return;
                    seq = readBe16(pkt, o + 6);
                } else return;
            } else {
                if (pkt.len < 20) return;
                const ihl: usize = @as(usize, pkt[0] & 0x0F) * 4;
                if (pkt.len < ihl + 8) return;
                if (pkt[ihl] == 0) { // Echo Reply
                    if (readBe16(pkt, ihl + 4) != self.our_id) return;
                    seq = readBe16(pkt, ihl + 6);
                    is_target = true;
                } else if (pkt[ihl] == 11) { // Time Exceeded
                    const po = ihl + 8;
                    if (pkt.len < po + 20 + 8) return;
                    const oo = po + @as(usize, pkt[po] & 0x0F) * 4;
                    if (pkt.len < oo + 8) return;
                    if (readBe16(pkt, oo + 4) != self.our_id) return;
                    seq = readBe16(pkt, oo + 6);
                } else return;
            }
            const s = slotBySeq(S, slots, seq) orelse return;
            s.reply(formatSrcIp(std.heap.page_allocator, src), is_target);
        }

        fn endCycle(_: *Self, _: []S) void {}
    };
}

/// ICMP error carried back for one of our UDP/TCP probes, IPv4 or IPv6.
const L4Error = struct {
    time_exceeded: bool,
    port_unreachable: bool,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    seq: ?u16,
};

fn parseIcmp4L4Error(pkt: []const u8) ?L4Error {
    if (pkt.len < 28 + 20 + 8) return null;
    const ihl: usize = @as(usize, pkt[0] & 0x0F) * 4;
    if (pkt.len < ihl + 8) return null;
    const icmp_type = pkt[ihl];
    const icmp_code = pkt[ihl + 1];
    if (icmp_type != 3 and icmp_type != 11) return null;
    const po = ihl + 8;
    if (pkt.len < po + 20 + 8) return null;
    const oo = po + @as(usize, pkt[po] & 0x0F) * 4;
    if (pkt.len < oo + 8) return null;
    return .{
        .time_exceeded = icmp_type == 11,
        .port_unreachable = icmp_type == 3 and icmp_code == 3,
        .proto = pkt[po + 9],
        .src_port = readBe16(pkt, oo),
        .dst_port = readBe16(pkt, oo + 2),
        .seq = if (pkt.len >= oo + 10) readBe16(pkt, oo + 8) else null,
    };
}

fn parseIcmp6L4Error(pkt: []const u8) ?L4Error {
    const info = parseIcmp6Error(pkt) orelse return null;
    return .{
        .time_exceeded = info.icmp_type == 3,
        .port_unreachable = info.icmp_type == 1 and info.icmp_code == 4,
        .proto = info.orig_proto,
        .src_port = info.orig_src_port,
        .dst_port = info.orig_dst_port,
        .seq = info.orig_seq,
    };
}

/// Find the in-flight probe a UDP/TCP error belongs to, by source port and,
/// when the router quoted enough of the payload, by sequence number.
fn slotByPort(comptime S: type, slots: []S, src_port: u16, seq: ?u16) ?*S {
    for (slots) |*s| {
        if (!s.sent or s.done or s.data.local_port != src_port or src_port == 0) continue;
        if (seq) |q| if (s.seq != q) continue;
        return s;
    }
    return null;
}

/// Record an ICMP error for one of our probes: Time Exceeded is a hop reply,
/// Port Unreachable from the target itself means the target was reached.
fn replyFromL4Error(comptime S: type, s: *S, e: L4Error, src: std.net.Address, target: std.net.Address) void {
    if (e.port_unreachable and sameTarget(src, target)) {
        s.reply(formatSrcIp(std.heap.page_allocator, src), true);
    } else if (e.time_exceeded) {
        s.reply(formatSrcIp(std.heap.page_allocator, src), false);
    }
}

/// UDP and TCP source ports for one run: hop N always sends from base + N,
/// so each hop keeps the same flow from cycle to cycle. Routers that spread
/// flows over paths of different lengths would otherwise send every cycle's
/// probe down a random path, and the target hop would show loss whenever the
/// path happened to be a hop longer than in the first cycle.
///
/// Every run reserves its own block of 256 ports (one per possible TTL), so
/// two runs of this probe never share a source port. The blocks sit below
/// the Linux and Windows ephemeral ranges. With more runs than blocks a
/// block is shared, and a port another program holds is handled where it is
/// used: UDP falls back to an ephemeral port when the bind fails, TCP when
/// the connect fails.
const PORT_BLOCK_FIRST: u16 = 20000;
const PORT_BLOCK_SIZE: u16 = 256;
const PORT_BLOCKS: usize = 39; // 20000-29983

const PortBlock = struct { base: u16, index: ?usize };

var g_port_blocks_mutex: std.Thread.Mutex = .{};
var g_port_blocks_used: [PORT_BLOCKS]bool = [_]bool{false} ** PORT_BLOCKS;

fn reservePortBlock() PortBlock {
    g_port_blocks_mutex.lock();
    defer g_port_blocks_mutex.unlock();
    var free: usize = 0;
    for (g_port_blocks_used) |used| {
        if (!used) free += 1;
    }
    if (free == 0) {
        const k = std.crypto.random.uintLessThan(usize, PORT_BLOCKS);
        return .{ .base = PORT_BLOCK_FIRST + @as(u16, @intCast(k)) * PORT_BLOCK_SIZE, .index = null };
    }
    var pick = std.crypto.random.uintLessThan(usize, free);
    for (&g_port_blocks_used, 0..) |*used, k| {
        if (used.*) continue;
        if (pick == 0) {
            used.* = true;
            return .{ .base = PORT_BLOCK_FIRST + @as(u16, @intCast(k)) * PORT_BLOCK_SIZE, .index = k };
        }
        pick -= 1;
    }
    unreachable;
}

fn releasePortBlock(b: PortBlock) void {
    const k = b.index orelse return;
    g_port_blocks_mutex.lock();
    defer g_port_blocks_mutex.unlock();
    g_port_blocks_used[k] = false;
}


/// UDP probes from one socket each (a fixed source port per hop, see
/// reservePortBlock), ICMP errors read from a raw socket.
fn LinuxUdpBackend(comptime v6: bool) type {
    return struct {
        icmp_sock: std.posix.socket_t,
        addr: std.net.Address,
        port: u16,
        base_port: u16,

        pub const SlotData = struct { sock: ?std.posix.socket_t = null, local_port: u16 = 0 };
        pub const max_batch: usize = 256;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn beginCycle(self: *Self) void {
            linuxDrain(self.icmp_sock);
        }

        fn send(self: *Self, s: *S) bool {
            const fam: u32 = if (v6) std.posix.AF.INET6 else std.posix.AF.INET;
            const sock = std.posix.socket(fam, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0) catch return false;
            s.data.sock = sock; // closed in endCycle
            var any = (if (v6) std.net.Address.parseIp6("::", 0) else std.net.Address.parseIp4("0.0.0.0", 0)) catch return false;
            any.setPort(self.base_port + s.hop);
            std.posix.bind(sock, &any.any, any.getOsSockLen()) catch {
                any.setPort(0);
                std.posix.bind(sock, &any.any, any.getOsSockLen()) catch return false;
            };
            s.data.local_port = linuxLocalPort(sock);
            if (!setLinuxHopLimit(sock, v6, s.hop)) return false;
            var target = self.addr;
            target.setPort(self.port);
            // The sequence number in the payload tells probes apart when a
            // router quotes enough of the datagram.
            var payload = [_]u8{0} ** 32;
            std.mem.writeInt(u16, payload[0..2], s.seq, .big);
            s.start_ms = std.time.milliTimestamp();
            _ = std.posix.sendto(sock, &payload, 0, &target.any, target.getOsSockLen()) catch return false;
            return true;
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            if (!linuxWaitReadable(self.icmp_sock, wait_ms)) return;
            linuxReadAll(self.icmp_sock, self, slots);
        }

        fn handle(self: *Self, slots: []S, pkt: []const u8, src: std.net.Address) void {
            const e = (if (v6) parseIcmp6L4Error(pkt) else parseIcmp4L4Error(pkt)) orelse return;
            if (e.proto != 17 or e.dst_port != self.port) return;
            const s = slotByPort(S, slots, e.src_port, e.seq) orelse return;
            replyFromL4Error(S, s, e, src, self.addr);
        }

        fn endCycle(_: *Self, slots: []S) void {
            for (slots) |*s| {
                if (s.data.sock) |fd| std.posix.close(fd);
                s.data = .{};
            }
        }
    };
}

/// TCP SYN probes (non-blocking connect with a hop limit), ICMP errors read
/// from a raw socket; a completed or refused connect means the target.
fn LinuxTcpBackend(comptime v6: bool) type {
    return struct {
        icmp_sock: std.posix.socket_t,
        addr: std.net.Address,
        port: u16,
        base_port: u16,
        /// Hop the target answered at (0 until known), set by the engine.
        target_hop: u16 = 0,

        pub const SlotData = struct { sock: ?std.posix.socket_t = null, local_port: u16 = 0, watch: bool = false };
        pub const max_batch: usize = 256;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn beginCycle(self: *Self) void {
            linuxDrain(self.icmp_sock);
        }

        fn send(self: *Self, s: *S) bool {
            if (self.open(s, true)) return true;
            // The hop's fixed port could not connect (another socket holds
            // the same connection): send this probe from an ephemeral port.
            return self.open(s, false);
        }

        fn open(self: *Self, s: *S, fixed_port: bool) bool {
            const fam: u32 = if (v6) std.posix.AF.INET6 else std.posix.AF.INET;
            const sock = std.posix.socket(fam, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, std.posix.IPPROTO.TCP) catch |err| {
                std.log.err("MTR TCP socket error: {any}", .{err});
                return false;
            };
            const reuse: c_int = 1;
            std.posix.setsockopt(sock, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, std.mem.asBytes(&reuse)) catch {};
            std.posix.setsockopt(sock, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&reuse)) catch {};
            // Close with a reset: no TIME_WAIT, so the hop's fixed port is
            // free again for the next cycle.
            const linger = extern struct { onoff: c_int, secs: c_int }{ .onoff = 1, .secs = 0 };
            std.posix.setsockopt(sock, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&linger)) catch {};
            if (fixed_port) {
                var local = (if (v6) std.net.Address.parseIp6("::", 0) else std.net.Address.parseIp4("0.0.0.0", 0)) catch unreachable;
                local.setPort(self.base_port + s.hop);
                std.posix.bind(sock, &local.any, local.getOsSockLen()) catch {}; // taken: the kernel picks a port
            }
            if (!setLinuxHopLimit(sock, v6, s.hop)) {
                std.posix.close(sock);
                return false;
            }
            var target = self.addr;
            target.setPort(self.port);
            s.start_ms = std.time.milliTimestamp();
            std.posix.connect(sock, &target.any, target.getOsSockLen()) catch |err| {
                if (err != error.WouldBlock) {
                    // A connect that fails at once (EADDRNOTAVAIL when the
                    // same connection already exists) leaves a socket that
                    // polls as writable with SO_ERROR 0: never watch it, or
                    // it reads as "target reached".
                    std.log.debug("MTR TCP connect error hop={d} fixed_port={}: {any}", .{ s.hop, fixed_port, err });
                    std.posix.close(sock);
                    return false;
                }
            };
            s.data.sock = sock; // closed once answered (closeSettled) or in endCycle
            s.data.local_port = linuxLocalPort(sock);
            s.data.watch = true;
            return true;
        }

        /// Close the socket of every probe that has its answer, so the
        /// kernel stops resending its SYN (at 1 s and 3 s) to a router that
        /// already replied: those copies would triple the probes each hop
        /// gets and trip the ICMP rate limits of routers.
        fn closeSettled(slots: []S) void {
            for (slots) |*s| {
                if (!s.done) continue;
                if (s.data.sock) |fd| std.posix.close(fd);
                s.data.sock = null;
            }
        }

        /// See TCP_PROBE_CLOSE_MS.
        fn closeStale(self: *Self, slots: []S) void {
            if (self.target_hop == 0) return;
            const now = std.time.milliTimestamp();
            for (slots) |*s| {
                if (!s.sent or s.done or s.hop >= self.target_hop) continue;
                if (now - s.start_ms < TCP_PROBE_CLOSE_MS) continue;
                if (s.data.sock) |fd| std.posix.close(fd);
                s.data.sock = null;
                s.data.watch = false;
            }
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            defer closeSettled(slots);
            self.closeStale(slots);
            var pfds: [258]std.posix.pollfd = undefined;
            var owner: [258]usize = undefined;
            pfds[0] = .{ .fd = self.icmp_sock, .events = std.os.linux.POLL.IN, .revents = 0 };
            var n: usize = 1;
            for (slots, 0..) |s, i| {
                if (n >= pfds.len) break;
                if (!s.sent or s.done or !s.data.watch) continue;
                const fd = s.data.sock orelse continue;
                pfds[n] = .{ .fd = fd, .events = std.os.linux.POLL.OUT | std.os.linux.POLL.ERR, .revents = 0 };
                owner[n] = i;
                n += 1;
            }
            const ready = std.posix.poll(pfds[0..n], @intCast(@max(0, wait_ms))) catch return;
            if (ready == 0) return;

            // ICMP first: when a router's error both reaches the raw socket
            // and fails the connect, only the raw copy names the router.
            if (pfds[0].revents & std.os.linux.POLL.IN != 0) linuxReadAll(self.icmp_sock, self, slots);

            for (pfds[1..n], owner[1..n]) |pfd, i| {
                if (pfd.revents & (std.os.linux.POLL.OUT | std.os.linux.POLL.ERR | std.os.linux.POLL.HUP) == 0) continue;
                const s = &slots[i];
                if (s.done) continue;
                const so_err = getTcpSoError(s.data.sock.?);
                if (so_err == 0 or so_err == @intFromEnum(std.posix.E.CONNREFUSED)) {
                    if (linuxSynRetransmitted(s.data.sock.?)) {
                        s.markLost();
                        continue;
                    }
                    s.reply(formatSrcIp(std.heap.page_allocator, self.addr), true);
                } else if (so_err == @intFromEnum(std.os.linux.E.HOSTUNREACH)) {
                    s.reply(null, false);
                } else {
                    s.data.watch = false; // stop polling a socket that will not tell us more
                }
            }
        }

        fn handle(self: *Self, slots: []S, pkt: []const u8, src: std.net.Address) void {
            const e = (if (v6) parseIcmp6L4Error(pkt) else parseIcmp4L4Error(pkt)) orelse return;
            if (e.proto != 6 or e.dst_port != self.port) return;
            const s = slotByPort(S, slots, e.src_port, null) orelse return;
            if (s.data.sock) |fd| if (linuxSynRetransmitted(fd)) return s.markLost();
            replyFromL4Error(S, s, e, src, self.addr);
        }

        fn endCycle(_: *Self, slots: []S) void {
            for (slots) |*s| {
                if (s.data.sock) |fd| std.posix.close(fd);
                s.data = .{};
            }
        }
    };
}

// ------------------------------------------------------------------
// Windows backends
// ------------------------------------------------------------------
extern "iphlpapi" fn IcmpSendEcho2(
    IcmpHandle: win.HANDLE,
    Event: ?win.HANDLE,
    ApcRoutine: ?*anyopaque,
    ApcContext: ?*anyopaque,
    DestinationAddress: u32,
    RequestData: ?*const anyopaque,
    RequestSize: u16,
    RequestOptions: ?*const IP_OPTION_INFORMATION,
    ReplyBuffer: ?*anyopaque,
    ReplySize: u32,
    Timeout: u32,
) callconv(.winapi) u32;
extern "iphlpapi" fn IcmpParseReplies(ReplyBuffer: ?*anyopaque, ReplySize: u32) callconv(.winapi) u32;
extern "iphlpapi" fn Icmp6ParseReplies(ReplyBuffer: ?*anyopaque, ReplySize: u32) callconv(.winapi) u32;
extern "kernel32" fn ResetEvent(hEvent: win.HANDLE) callconv(.winapi) win.BOOL;

const WIN_WAIT_OBJECT_0: u32 = 0;
const WIN_WAIT_TIMEOUT: u32 = 0x102;
const WIN_EVENT_ALL_ACCESS: u32 = 0x1F0003;
const WIN_CREATE_EVENT_MANUAL_RESET: u32 = 1;
const WIN_IP_REQ_TIMED_OUT: u32 = 11010;
const WIN_TCP_INITIAL_RTO_MS: i64 = 1000;

/// An unanswered TCP probe before the target hop is closed this long after
/// its send, before the kernel's first SYN resend (1 s on Linux and
/// Windows). A resend only adds load to a router that is already dropping
/// replies to stay under its ICMP rate limit; a reply that still comes for
/// the first SYN is matched from the ICMP socket, which needs no TCP socket.
const TCP_PROBE_CLOSE_MS: i64 = 700;
// Room for the reply structure, the echoed data, the quoted packet of an
// error reply and the IO_STATUS_BLOCK an asynchronous request also stores.
const WIN_ICMP_REPLY_BUF: usize = 1024;

/// ICMP echo through the IP Helper API, IPv4 or IPv6. Every hop gets its own
/// handle, event and reply buffer, so all hops of a cycle can be in flight
/// at once (asynchronous IcmpSendEcho2 / Icmp6SendEcho2, completion signalled
/// on the event).
fn WinIcmpBackend(comptime v6: bool) type {
    return struct {
        dest4: u32 = 0,
        src6: WsaSockaddrIn6 = undefined,
        dst6: WsaSockaddrIn6 = undefined,
        handles: [256]?win.HANDLE = [_]?win.HANDLE{null} ** 256,
        events: [256]?win.HANDLE = [_]?win.HANDLE{null} ** 256,
        pending: [256]bool = [_]bool{false} ** 256,
        bufs: *[256]ReplyBuf,

        const ReplyBuf = struct { b: [WIN_ICMP_REPLY_BUF]u8 align(8) };
        pub const SlotData = struct {};
        // WaitForMultipleObjects takes at most 64 handles.
        pub const max_batch: usize = 60;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn create() ?Self {
            const bufs = std.heap.page_allocator.create([256]ReplyBuf) catch return null;
            return .{ .bufs = bufs };
        }

        fn deinit(self: *Self) void {
            // A buffer may only be freed once Windows is done writing to it.
            self.waitPending(MTR_PROBE_TIMEOUT_MS + 2000);
            for (0..256) |i| {
                if (self.pending[i]) continue; // never completed: leak rather than risk a write into freed memory
                if (self.handles[i]) |h| _ = IcmpCloseHandle(h);
                if (self.events[i]) |e| win.CloseHandle(e);
            }
            for (self.pending) |p| if (p) return;
            std.heap.page_allocator.destroy(self.bufs);
        }

        fn beginCycle(_: *Self) void {}

        fn send(self: *Self, s: *S) bool {
            const i: usize = s.hop;
            if (self.pending[i]) return false; // last cycle's request for this hop never completed
            if (self.handles[i] == null) {
                const h = if (v6) Icmp6CreateFile() else IcmpCreateFile();
                if (h == win.INVALID_HANDLE_VALUE) {
                    std.log.err("MTR ICMP handle creation failed hop={d}", .{s.hop});
                    return false;
                }
                self.handles[i] = h;
            }
            if (self.events[i] == null) {
                self.events[i] = win.kernel32.CreateEventExW(null, null, WIN_CREATE_EVENT_MANUAL_RESET, WIN_EVENT_ALL_ACCESS) orelse return false;
            }
            const ev = self.events[i].?;
            _ = ResetEvent(ev);
            var opts = IP_OPTION_INFORMATION{
                .Ttl = @intCast(s.hop), // also the IPv6 hop limit
                .Tos = 0,
                .Flags = 0,
                .OptionsSize = 0,
                .OptionsData = null,
            };
            const data = &[_]u8{0} ** 32;
            s.start_ms = std.time.milliTimestamp();
            const rc = if (v6)
                Icmp6SendEcho2(self.handles[i].?, ev, null, null, &self.src6, &self.dst6, data.ptr, data.len, &opts, &self.bufs[i].b, WIN_ICMP_REPLY_BUF, @intCast(MTR_PROBE_TIMEOUT_MS))
            else
                IcmpSendEcho2(self.handles[i].?, ev, null, null, self.dest4, data.ptr, data.len, &opts, &self.bufs[i].b, WIN_ICMP_REPLY_BUF, @intCast(MTR_PROBE_TIMEOUT_MS));
            if (rc == 0 and win.kernel32.GetLastError() != .IO_PENDING) {
                std.log.debug("MTR IcmpSendEcho2 failed hop={d} err={d}", .{ s.hop, @intFromEnum(win.kernel32.GetLastError()) });
                return false;
            }
            self.pending[i] = true;
            return true;
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            var hs: [64]win.HANDLE = undefined;
            var n: u32 = 0;
            for (slots) |s| {
                if (n >= hs.len) break;
                if (!s.sent or !self.pending[s.hop]) continue;
                hs[n] = self.events[s.hop].?;
                n += 1;
            }
            if (n == 0) {
                std.Thread.sleep(@as(u64, @intCast(@max(0, wait_ms))) * std.time.ns_per_ms);
                return;
            }
            const r = win.kernel32.WaitForMultipleObjects(n, &hs, 0, @intCast(@max(0, wait_ms)));
            if (r == WIN_WAIT_TIMEOUT or r >= WIN_WAIT_OBJECT_0 + n) return;
            for (slots) |*s| {
                if (!s.sent or !self.pending[s.hop]) continue;
                if (win.kernel32.WaitForSingleObject(self.events[s.hop].?, 0) != WIN_WAIT_OBJECT_0) continue;
                self.pending[s.hop] = false;
                self.complete(s);
            }
        }

        fn complete(self: *Self, s: *S) void {
            const buf = &self.bufs[s.hop].b;
            const pa = std.heap.page_allocator;
            if (v6) {
                const count = Icmp6ParseReplies(buf, WIN_ICMP_REPLY_BUF);
                const rep = std.mem.bytesAsValue(ICMPV6_ECHO_REPLY, buf[0..@sizeOf(ICMPV6_ECHO_REPLY)]);
                const has_addr = !std.mem.allEqual(u8, &rep.Address.sin6_addr, 0);
                if (count == 0 and (rep.Status == 0 or rep.Status == WIN_IP_REQ_TIMED_OUT or !has_addr)) return;
                // Drop the scope id for display: a %scope suffix would only confuse the GUI.
                const ip = formatSrcIp(pa, std.net.Address.initIp6(rep.Address.sin6_addr, 0, 0, 0));
                s.reply(ip, rep.Status == 0); // IP_SUCCESS: the target answered
                s.latency_ms = @min(s.latency_ms, @as(u64, rep.RoundTripTime));
            } else {
                const count = IcmpParseReplies(buf, WIN_ICMP_REPLY_BUF);
                const rep = std.mem.bytesAsValue(ICMP_ECHO_REPLY, buf[0..@sizeOf(ICMP_ECHO_REPLY)]);
                if (count == 0 and (rep.Status == 0 or rep.Status == WIN_IP_REQ_TIMED_OUT or rep.Address == 0)) return;
                s.reply(formatWindowsIp(pa, rep.Address), rep.Status == 0);
                // The stack's own round-trip time is exact; ours includes how
                // late this thread noticed the completion.
                s.latency_ms = @min(s.latency_ms, @as(u64, rep.RoundTripTime));
            }
        }

        fn waitPending(self: *Self, max_ms: i64) void {
            const until = std.time.milliTimestamp() + max_ms;
            for (0..256) |i| {
                if (!self.pending[i]) continue;
                const left = until - std.time.milliTimestamp();
                if (win.kernel32.WaitForSingleObject(self.events[i].?, @intCast(@max(0, left))) == WIN_WAIT_OBJECT_0) {
                    self.pending[i] = false;
                }
            }
        }

        fn endCycle(self: *Self, _: []S) void {
            // Replies nobody waits for any more (hops past the target, or a
            // stopped run) still have to land before the buffer is reused.
            self.waitPending(1500);
        }
    };
}

fn windowsWaitReadable(sock: WSA_SOCKET, wait_ms: i64) bool {
    var read_fds: ws2_32.fd_set = undefined;
    windowsFdSetZero(&read_fds);
    windowsFdSetAdd(&read_fds, sock);
    const ms = @max(0, wait_ms);
    var tv = ws2_32.timeval{ .sec = @intCast(@divFloor(ms, 1000)), .usec = @intCast(@mod(ms, 1000) * 1000) };
    const ready = ws2_32.select(0, &read_fds, null, null, &tv);
    return ready != WSA_SOCKET_ERROR and ready > 0;
}

/// Source address of a captured ICMPv4 packet (full IP datagram from
/// SIO_RCVALL) or ICMPv6 packet (header optional, see
/// parseWindowsIcmp6Capture).
const WinCaptured = struct { err: L4Error, src: std.net.Address };


fn parseWindowsCapture(v6: bool, pkt: []const u8, from6: *const WsaSockaddrIn6) ?WinCaptured {
    if (v6) {
        const p = parseWindowsIcmp6Capture(pkt) orelse return null;
        const src_bytes: [16]u8 = p.src orelse from6.addr;
        const e = L4Error{
            .time_exceeded = p.info.icmp_type == 3,
            .port_unreachable = p.info.icmp_type == 1 and p.info.icmp_code == 4,
            .proto = p.info.orig_proto,
            .src_port = p.info.orig_src_port,
            .dst_port = p.info.orig_dst_port,
            .seq = p.info.orig_seq,
        };
        return .{ .err = e, .src = std.net.Address.initIp6(src_bytes, 0, 0, 0) };
    }
    // SIO_RCVALL hands us every IP packet: keep ICMP only.
    if (pkt.len < 20 or pkt[9] != 1) return null;
    const e = parseIcmp4L4Error(pkt) orelse return null;
    var src_bytes: [4]u8 = undefined;
    @memcpy(&src_bytes, pkt[12..16]);
    return .{ .err = e, .src = std.net.Address.initIp4(src_bytes, 0) };
}

/// Shared by the Windows UDP and TCP backends: read every captured packet
/// and hand the ICMP errors to `ctx.handleError`.
fn windowsReadCapture(v6: bool, sock: WSA_SOCKET, ctx: anytype, slots: anytype) void {
    var guard: usize = 0;
    while (guard < 4096) : (guard += 1) {
        var buf: [1024]u8 = undefined;
        var from6: WsaSockaddrIn6 = std.mem.zeroes(WsaSockaddrIn6);
        var from_len: i32 = @sizeOf(WsaSockaddrIn6);
        const n = ws2_32.recvfrom(sock, &buf, buf.len, 0, @ptrCast(&from6), &from_len);
        if (n == WSA_SOCKET_ERROR or n <= 0) return;
        const c = parseWindowsCapture(v6, buf[0..@intCast(n)], &from6) orelse continue;
        ctx.icmp_seen = true;
        ctx.handleError(slots, c.err, c.src);
    }
}

const WinSockaddr = struct {
    in4: ws2_32.sockaddr.in = undefined,
    in6: WsaSockaddrIn6 = undefined,
    v6: bool,

    fn init(v6: bool, addr: std.net.Address, port: u16) WinSockaddr {
        var r = WinSockaddr{ .v6 = v6 };
        if (v6) {
            r.in6 = windowsSockaddrIn6FromAddress(addr, port);
        } else {
            r.in4 = windowsSockaddrFromAddress(addr);
            r.in4.port = ws2_32.htons(port);
        }
        return r;
    }

    fn ptr(self: *const WinSockaddr) *const ws2_32.sockaddr {
        return if (self.v6) @ptrCast(&self.in6) else @ptrCast(&self.in4);
    }

    fn len(self: *const WinSockaddr) i32 {
        return if (self.v6) @sizeOf(WsaSockaddrIn6) else @sizeOf(ws2_32.sockaddr.in);
    }
};

/// UDP probes whose ICMP errors are read from a raw capture socket.
fn WinUdpBackend(comptime v6: bool) type {
    return struct {
        capture: WSA_SOCKET,
        addr: std.net.Address,
        port: u16,
        icmp_seen: bool = false,
        base_port: u16,

        pub const SlotData = struct { local_port: u16 = 0 };
        pub const max_batch: usize = 256;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn beginCycle(self: *Self) void {
            if (v6) drainWindowsIcmp6Socket(self.capture) else drainWindowsIcmpSocket(self.capture);
        }

        fn send(self: *Self, s: *S) bool {
            const fam: i32 = if (v6) WSA_AF_INET6 else WSA_AF_INET;
            const sock = winSocket(fam, WSA_SOCK_DGRAM, ws2_32.IPPROTO.UDP);
            if (sock == WSA_INVALID_SOCKET) {
                std.log.err("MTR UDP Windows probe socket error: {d}", .{winsockError()});
                return false;
            }
            // Closed right after sending: Windows hands ICMP errors to the
            // raw capture socket only when no socket owns the datagram.
            defer closeWindowsSocket(sock);
            const any = (if (v6) std.net.Address.parseIp6("::", 0) else std.net.Address.parseIp4("0.0.0.0", 0)) catch return false;
            const fixed = WinSockaddr.init(v6, any, self.base_port + s.hop);
            if (ws2_32.bind(sock, fixed.ptr(), fixed.len()) == WSA_SOCKET_ERROR) {
                const ephemeral = WinSockaddr.init(v6, any, 0);
                if (ws2_32.bind(sock, ephemeral.ptr(), ephemeral.len()) == WSA_SOCKET_ERROR) return false;
            }
            s.data.local_port = if (v6) getWindowsLocalPort6(sock) else getWindowsLocalPort(sock);
            if (s.data.local_port == 0) return false;
            const ok = if (v6)
                setWindowsSocketInt(sock, WSA_IPPROTO_IPV6, WSA_IPV6_UNICAST_HOPS, s.hop)
            else
                setWindowsSocketInt(sock, WSA_IPPROTO_IP, WSA_IP_TTL, s.hop);
            if (!ok) return false;
            const target = WinSockaddr.init(v6, self.addr, self.port);
            var payload = [_]u8{0} ** 32;
            std.mem.writeInt(u16, payload[0..2], s.seq, .big);
            s.start_ms = std.time.milliTimestamp();
            return ws2_32.sendto(sock, &payload, payload.len, 0, target.ptr(), target.len()) != WSA_SOCKET_ERROR;
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            if (!windowsWaitReadable(self.capture, wait_ms)) return;
            windowsReadCapture(v6, self.capture, self, slots);
        }

        fn handleError(self: *Self, slots: []S, e: L4Error, src: std.net.Address) void {
            if (e.proto != 17 or e.dst_port != self.port) return;
            const s = slotByPort(S, slots, e.src_port, e.seq) orelse return;
            replyFromL4Error(S, s, e, src, self.addr);
        }

        fn endCycle(_: *Self, slots: []S) void {
            for (slots) |*s| s.data = .{};
        }
    };
}

/// TCP SYN probes. ICMP errors come from the raw capture socket; a completed
/// or refused connect means the target. IPv6 also sends a "tracer" SYN from
/// a socket closed right away: Windows delivers an ICMPv6 error to the raw
/// socket only when no socket owns it, and the kept-open "reacher" SYN's
/// errors are consumed by the stack.
fn WinTcpBackend(comptime v6: bool) type {
    return struct {
        capture: WSA_SOCKET,
        addr: std.net.Address,
        port: u16,
        icmp_seen: bool = false,

        base_port: u16,
        /// Hop the target answered at (0 until known), set by the engine.
        target_hop: u16 = 0,

        pub const SlotData = struct { sock: ?WSA_SOCKET = null, local_port: u16 = 0, tracer_port: u16 = 0, watch: bool = false, retried: bool = false };
        // select() takes at most 64 sockets per set.
        pub const max_batch: usize = 60;
        const Self = @This();
        const S = MtrSlot(SlotData);

        fn beginCycle(self: *Self) void {
            if (v6) drainWindowsIcmp6Socket(self.capture) else drainWindowsIcmpSocket(self.capture);
        }

        fn setHop(sock: WSA_SOCKET, hop: u16) bool {
            return if (v6)
                setWindowsSocketInt(sock, WSA_IPPROTO_IPV6, WSA_IPV6_UNICAST_HOPS, hop)
            else
                setWindowsSocketInt(sock, WSA_IPPROTO_IP, WSA_IP_TTL, hop);
        }

        fn send(self: *Self, s: *S) bool {
            // IPv6 times from the tracer SYN, sent first.
            s.start_ms = std.time.milliTimestamp();
            if (v6) self.sendTracer(s);
            if (self.open(s, !v6)) return true;
            // The hop's fixed port could not connect (another socket holds
            // the same connection): send this probe from an ephemeral port.
            return !v6 and self.open(s, false);
        }

        fn connectStarted(sock: WSA_SOCKET, target: *const WinSockaddr) bool {
            if (ws2_32.connect(sock, target.ptr(), target.len()) != WSA_SOCKET_ERROR) return true;
            const err = winsockError();
            return err == @intFromEnum(ws2_32.WinsockError.WSAEWOULDBLOCK) or err == @intFromEnum(ws2_32.WinsockError.WSAEINPROGRESS);
        }

        /// IPv6: the SYN the routers answer, from a socket closed at once
        /// (fixed port per hop, ephemeral if that cannot connect).
        fn sendTracer(self: *Self, s: *S) void {
            const target = WinSockaddr.init(v6, self.addr, self.port);
            s.data.tracer_port = 0;
            for ([_]bool{ true, false }) |fixed_port| {
                const tracer = winSocket(WSA_AF_INET6, WSA_SOCK_STREAM, WSA_IPPROTO_TCP);
                if (tracer == WSA_INVALID_SOCKET) return;
                defer closeWindowsSocket(tracer);
                if (fixed_port) bindWindowsTcpPort(tracer, v6, self.base_port + s.hop);
                if (!setWindowsSocketNonBlocking(tracer) or !setHop(tracer, s.hop)) return;
                if (connectStarted(tracer, &target)) {
                    s.data.tracer_port = getWindowsLocalPort6(tracer);
                    return;
                }
            }
        }

        fn open(self: *Self, s: *S, fixed_port: bool) bool {
            const fam: i32 = if (v6) WSA_AF_INET6 else WSA_AF_INET;
            const target = WinSockaddr.init(v6, self.addr, self.port);
            const sock = winSocket(fam, WSA_SOCK_STREAM, WSA_IPPROTO_TCP);
            if (sock == WSA_INVALID_SOCKET) {
                std.log.err("MTR TCP Windows probe socket error: {d}", .{winsockError()});
                return false;
            }
            var ok = false;
            defer if (!ok) closeWindowsSocket(sock);
            if (!setWindowsSocketNonBlocking(sock)) return false;
            // No SO_REUSEADDR: on Windows it lets a bind take a port another
            // socket is using, and the clash only shows once the connect has
            // started. Without it a taken port fails the bind and the connect
            // picks an ephemeral one. Hard close (reset, no TIME_WAIT) keeps
            // our own fixed port free for the next cycle.
            const linger = extern struct { onoff: u16, secs: u16 }{ .onoff = 1, .secs = 0 };
            _ = ws2_32.setsockopt(sock, WSA_SOL_SOCKET, WSA_SO_LINGER, @ptrCast(&linger), @sizeOf(@TypeOf(linger)));
            if (fixed_port) bindWindowsTcpPort(sock, v6, self.base_port + s.hop);
            if (!setHop(sock, s.hop)) return false;
            if (!v6) s.start_ms = std.time.milliTimestamp();
            if (!connectStarted(sock, &target)) {
                std.log.debug("MTR TCP Windows connect error hop={d} fixed_port={}: {d}", .{ s.hop, fixed_port, winsockError() });
                return false;
            }
            const local_port = if (v6) getWindowsLocalPort6(sock) else getWindowsLocalPort(sock);
            if (local_port == 0) return false;
            ok = true;
            s.data.sock = sock; // closed once answered (closeSettled) or in endCycle
            s.data.local_port = local_port;
            s.data.watch = true;
            return true;
        }

        /// See LinuxTcpBackend.closeSettled: stop SYN resends to hops that
        /// have answered.
        fn closeSettled(slots: []S) void {
            for (slots) |*s| {
                if (!s.done) continue;
                if (s.data.sock) |sock| closeWindowsSocket(sock);
                s.data.sock = null;
            }
        }

        /// See TCP_PROBE_CLOSE_MS.
        fn closeStale(self: *Self, slots: []S) void {
            if (self.target_hop == 0) return;
            const now = std.time.milliTimestamp();
            for (slots) |*s| {
                if (!s.sent or s.done or s.hop >= self.target_hop) continue;
                if (now - s.start_ms < TCP_PROBE_CLOSE_MS) continue;
                if (s.data.sock) |fd| closeWindowsSocket(fd);
                s.data.sock = null;
                s.data.watch = false;
            }
        }

        fn poll(self: *Self, slots: []S, wait_ms: i64) void {
            defer closeSettled(slots);
            self.closeStale(slots);
            var read_fds: ws2_32.fd_set = undefined;
            windowsFdSetZero(&read_fds);
            windowsFdSetAdd(&read_fds, self.capture);
            var write_fds: ws2_32.fd_set = undefined;
            windowsFdSetZero(&write_fds);
            var except_fds: ws2_32.fd_set = undefined;
            windowsFdSetZero(&except_fds);
            for (slots) |s| {
                if (!s.sent or s.done or !s.data.watch) continue;
                const sock = s.data.sock orelse continue;
                windowsFdSetAdd(&write_fds, sock);
                windowsFdSetAdd(&except_fds, sock);
            }
            const ms = @max(0, wait_ms);
            var tv = ws2_32.timeval{ .sec = @intCast(@divFloor(ms, 1000)), .usec = @intCast(@mod(ms, 1000) * 1000) };
            const has_tcp = write_fds.fd_count > 0;
            const ready = ws2_32.select(0, &read_fds, if (has_tcp) &write_fds else null, if (has_tcp) &except_fds else null, &tv);
            if (ready == WSA_SOCKET_ERROR or ready == 0) return;

            // ICMP first, so a hop error that also fails the connect keeps
            // the router's address.
            if (windowsFdSetIsSet(&read_fds, self.capture)) windowsReadCapture(v6, self.capture, self, slots);

            for (slots) |*s| {
                if (!s.sent or s.done or !s.data.watch) continue;
                const sock = s.data.sock orelse continue;
                if (!windowsFdSetIsSet(&write_fds, sock) and !windowsFdSetIsSet(&except_fds, sock)) continue;
                const so_err = getWindowsSocketInt(sock, WSA_SOL_SOCKET, WSA_SO_ERROR);
                if (so_err == 0 or so_err == @intFromEnum(ws2_32.WinsockError.WSAECONNREFUSED)) {
                    s.reply(formatSrcIp(std.heap.page_allocator, self.addr), true);
                } else if (so_err == @intFromEnum(ws2_32.WinsockError.WSAEHOSTUNREACH) or so_err == @intFromEnum(ws2_32.WinsockError.WSAENETUNREACH)) {
                    s.reply(null, false);
                } else if (!v6 and !s.data.retried and (so_err == @intFromEnum(ws2_32.WinsockError.WSAEADDRINUSE) or so_err == @intFromEnum(ws2_32.WinsockError.WSAEADDRNOTAVAIL))) {
                    // Windows reports a clash with an existing connection on
                    // the hop's fixed port only after the connect started, and
                    // no SYN went out: resend this probe from an ephemeral port.
                    closeWindowsSocket(sock);
                    s.data.sock = null;
                    s.data.retried = true;
                    if (!self.open(s, false)) s.data.watch = false;
                } else {
                    s.data.watch = false;
                }
            }
        }

        fn handleError(self: *Self, slots: []S, e: L4Error, src: std.net.Address) void {
            if (e.proto != 6 or e.dst_port != self.port) return;
            for (slots) |*s| {
                if (!s.sent or s.done) continue;
                const p = e.src_port;
                if (p == 0) return;
                if (s.data.local_port != p and s.data.tracer_port != p) continue;
                // Windows resends an unanswered SYN after its initial
                // retransmission timeout (1 s) and offers no way to tell
                // (SIO_TCP_INFO is refused while connecting), so a router
                // error that comes later may answer the resent copy and its
                // time would be off by a second: count it as lost. The
                // IPv6 tracer socket is closed right after its single SYN.
                if (e.time_exceeded and s.data.local_port == p and s.data.sock != null and
                    std.time.milliTimestamp() - s.start_ms >= WIN_TCP_INITIAL_RTO_MS) return s.markLost();
                replyFromL4Error(S, s, e, src, self.addr);
                return;
            }
        }

        fn endCycle(_: *Self, slots: []S) void {
            for (slots) |*s| {
                if (s.data.sock) |sock| closeWindowsSocket(sock);
                s.data = .{};
            }
        }
    };
}

fn isTestActive(test_id: []const u8, generation: u64) bool {
    g_mutex.lock();
    defer g_mutex.unlock();
    for (g_running.items) |it| {
        if (std.mem.eql(u8, it.id, test_id) and it.generation == generation) {
            return it.active;
        }
    }
    return false;
}

pub fn appendActiveTestIds(out: *std.ArrayList(u8), first: *bool) !void {
    g_mutex.lock();
    defer g_mutex.unlock();
    for (g_running.items) |it| {
        if (!it.active) continue;
        if (!first.*) try out.append(g_allocator, ',');
        first.* = false;
        try out.writer(g_allocator).print("\"{s}\"", .{it.id});
    }
}

/// Used when a new run for a stopped test can't be spawned at all: with no
/// replacement thread there is nobody left to report completion (e.g. a
/// permanent test resumed right after a probe process restart), so the Core
/// must be told explicitly or the test hangs at "running" forever. Mirrors
/// iperf3_runner.completeNow.
pub fn completeNow(test_id: []const u8) void {
    if (config.get().uuid == null) return;
    var complete_buf: [256]u8 = undefined;
    var complete_len: usize = 0;
    const complete_parts = [_][]const u8{
        "{\"type\":\"test_complete\",\"test_id\":\"",
        test_id,
        "\"}",
    };
    for (complete_parts) |part| {
        if (complete_len + part.len > complete_buf.len) break;
        @memcpy(complete_buf[complete_len .. complete_len + part.len], part);
        complete_len += part.len;
    }
    if (complete_len > 0) wss_client.sendJson(complete_buf[0..complete_len]);
}

fn isCurrentGeneration(test_id: []const u8, generation: u64) bool {
    g_mutex.lock();
    defer g_mutex.unlock();
    return (g_generations.get(test_id) orelse 0) == generation;
}

fn sendComplete(test_id: []const u8, generation: u64) void {
    // A newer run (fresh registerActiveTest call bumping g_generations) has
    // since started for this same test_id -- e.g. the Core restarted the
    // test while this stale worker was still unwinding. Sending
    // test_complete now would make the Core mark the test "completed" while
    // the new generation is still actively streaming results under the same
    // ID, so stay silent and let the new generation report its own
    // completion when it actually finishes.
    if (!isCurrentGeneration(test_id, generation)) return;
    if (config.get().uuid == null) return;
    var complete_buf: [256]u8 = undefined;
    var complete_len: usize = 0;
    const complete_parts = [_][]const u8{
        "{\"type\":\"test_complete\",\"test_id\":\"",
        test_id,
        "\"}",
    };
    for (complete_parts) |part| {
        if (complete_len + part.len > complete_buf.len) break;
        @memcpy(complete_buf[complete_len .. complete_len + part.len], part);
        complete_len += part.len;
    }
    if (complete_len > 0) wss_client.sendJson(complete_buf[0..complete_len]);
}

fn buildHopJson(pa: std.mem.Allocator, hop: u8, hop_ip: ?[]u8, latencies: []const u64, sent_count: u32, host_name: ?[]const u8, reached: bool) ![]u8 {
    var root = std.json.ObjectMap.init(pa);
    defer {
        var it = root.iterator();
        while (it.next()) |entry| {
            pa.free(entry.key_ptr.*);
            switch (entry.value_ptr.*) {
                .string => |s| pa.free(s),
                .array => |arr| {
                    for (arr.items) |item| {
                        switch (item) {
                            .integer => {},
                            else => {},
                        }
                    }
                    arr.deinit();
                },
                else => {},
            }
        }
        root.deinit();
    }

    const hop_key = pa.dupe(u8, "hop") catch return error.OutOfMemory;
    root.put(hop_key, .{ .integer = hop }) catch { pa.free(hop_key); return error.OutOfMemory; };

    var ip_str: []u8 = "";
    if (hop_ip) |h| {
        ip_str = pa.dupe(u8, h) catch return error.OutOfMemory;
    }
    const ip_key = pa.dupe(u8, "ip") catch { if (hop_ip != null) pa.free(ip_str); return error.OutOfMemory; };
    root.put(ip_key, .{ .string = ip_str }) catch { pa.free(ip_key); if (hop_ip != null) pa.free(ip_str); return error.OutOfMemory; };

    const host_str = host_name orelse "";
    const host_copy = pa.dupe(u8, host_str) catch return error.OutOfMemory;
    const host_key = pa.dupe(u8, "host") catch { pa.free(host_copy); return error.OutOfMemory; };
    root.put(host_key, .{ .string = host_copy }) catch { pa.free(host_key); pa.free(host_copy); return error.OutOfMemory; };

    const sent_key = pa.dupe(u8, "sent") catch return error.OutOfMemory;
    root.put(sent_key, .{ .integer = @intCast(sent_count) }) catch { pa.free(sent_key); return error.OutOfMemory; };

    const reached_key = pa.dupe(u8, "reached") catch return error.OutOfMemory;
    root.put(reached_key, .{ .bool = reached }) catch { pa.free(reached_key); return error.OutOfMemory; };

    var latencies_arr = std.json.Array.init(pa);
    errdefer {
        for (latencies_arr.items) |item| {
            switch (item) {
                .integer => {},
                else => {},
            }
        }
        latencies_arr.deinit();
    }
    for (latencies) |l| {
        latencies_arr.append(.{ .integer = @intCast(l) }) catch return error.OutOfMemory;
    }
    const lat_key = pa.dupe(u8, "latencies") catch { latencies_arr.deinit(); return error.OutOfMemory; };
    root.put(lat_key, .{ .array = latencies_arr }) catch { pa.free(lat_key); latencies_arr.deinit(); return error.OutOfMemory; };

    var list = std.ArrayList(u8){};
    defer list.deinit(pa);
    const root_value: std.json.Value = .{ .object = root };
    list.print(pa, "{f}", .{std.json.fmt(root_value, .{})}) catch return error.OutOfMemory;
    return list.toOwnedSlice(pa);
}

fn sendCycleReport(test_id: []const u8, hop_reports: []const []const u8, first_cycle_resumed: bool) void {
    const pa = std.heap.page_allocator;
    // Concatenate the already-serialized hop JSON objects directly. The
    // previous parse-each-hop-into-a-Value-and-re-serialize approach leaked
    // the parse arena of every hop of every cycle (page_allocator pins whole
    // pages per arena), OOMing long-running unlimited tests within days.
    var list = std.ArrayList(u8){};
    defer list.deinit(pa);
    list.print(pa, "{{\"type\":\"test_result\",\"test_id\":{f},\"probe_uuid\":{f},\"data\":{{", .{
        std.json.fmt(test_id, .{}),
        std.json.fmt(config.get().uuid orelse "", .{}),
    }) catch return;
    if (first_cycle_resumed) {
        list.appendSlice(pa, "\"resumed\":true,") catch return;
    }
    list.appendSlice(pa, "\"hops\":[") catch return;
    for (hop_reports, 0..) |hr, i| {
        if (i > 0) list.append(pa, ',') catch return;
        list.appendSlice(pa, hr) catch return;
    }
    list.appendSlice(pa, "]}}") catch return;
    wss_client.sendJson(list.items);
}

pub fn stop(test_id: []const u8) void {
    stopInternal(test_id, false);
}

/// stop() + an atomic pre-bump of the generation counter under g_mutex, used
/// by the stop->restart path (wss_client.handleMessage spawning a new MTR run
/// of the same test_id). Mirrors iperf3_runner.stopForRestart: guarantees the
/// killed run's own sendComplete() always observes that a newer generation
/// exists -- even if the replacement thread hasn't called registerActiveTest
/// yet -- so its stale test_complete is suppressed instead of racing ahead of
/// the restart and marking the test "completed" while the new generation
/// keeps streaming results under the same ID.
pub fn stopForRestart(test_id: []const u8) void {
    stopInternal(test_id, true);
}

fn stopInternal(test_id: []const u8, restarting: bool) void {
    g_mutex.lock();
    defer g_mutex.unlock();
    if (restarting) _ = nextGenerationLocked(test_id);
    var i: usize = 0;
    while (i < g_running.items.len) {
        const it = g_running.items[i];
        if (std.mem.eql(u8, it.id, test_id)) {
            _ = g_running.orderedRemove(i);
            g_allocator.free(it.id);
            continue;
        }
        i += 1;
    }
}

pub fn stopAll() void {
    g_mutex.lock();
    defer g_mutex.unlock();
    for (g_running.items) |*it| {
        it.active = false;
    }
}

const testing = std.testing;

test "icmpChecksum: satisfies the Internet checksum (RFC 1071) validation invariant" {
    // A general identity of one's-complement checksums, true for any data:
    // computing the checksum with the checksum field zeroed, writing that
    // result back into the field, then recomputing over the whole buffer
    // must yield exactly 0 -- this is what makes the checksum
    // self-validating on the receiving end. No hand-derived expected value
    // needed; the algorithm checks itself.
    var data = [_]u8{ 0x08, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01, 'p', 'i', 'n', 'g' };
    const cs = icmpChecksum(&data);
    std.mem.writeInt(u16, data[2..4], cs, .big);
    try testing.expectEqual(@as(u16, 0), icmpChecksum(&data));
}

test "icmpChecksum: also validates for odd-length data (padded byte)" {
    var data = [_]u8{ 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 'x' };
    const cs = icmpChecksum(&data);
    std.mem.writeInt(u16, data[2..4], cs, .big);
    try testing.expectEqual(@as(u16, 0), icmpChecksum(&data));
}

// mtr.zig's generation/active-run bookkeeping and packet builders allocate
// through the module-global g_allocator (set by init()), which -- like
// config.zig's globals -- is a process-lifetime singleton never designed to
// be freed/reset between calls. Use page_allocator (no leak tracking) for
// these instead of fighting that pre-existing shape, same rationale as
// config.zig's load/save tests. Each test calls init() itself and uses a
// unique test_id, so tests stay independent regardless of run order.

test "buildIcmpEchoPacket: header fields are correct and the embedded checksum validates" {
    init(std.heap.page_allocator);
    const pkt = try buildIcmpEchoPacket(0x1234, 0x0001, "ping-payload");
    defer std.heap.page_allocator.free(pkt);

    try testing.expectEqual(@as(usize, 8 + "ping-payload".len), pkt.len);
    try testing.expectEqual(@as(u8, 8), pkt[0]); // Echo Request
    try testing.expectEqual(@as(u8, 0), pkt[1]); // Code
    try testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, pkt[4..6], .big));
    try testing.expectEqual(@as(u16, 0x0001), std.mem.readInt(u16, pkt[6..8], .big));
    try testing.expectEqualStrings("ping-payload", pkt[8..]);
    try testing.expectEqual(@as(u16, 0), icmpChecksum(pkt));
}

test "buildIcmp6EchoPacket: header fields are correct, checksum field deliberately left zero" {
    init(std.heap.page_allocator);
    const pkt = try buildIcmp6EchoPacket(0x5678, 0x0002, "v6");
    defer std.heap.page_allocator.free(pkt);

    try testing.expectEqual(@as(u8, 128), pkt[0]); // Echo Request (ICMPv6)
    try testing.expectEqual(@as(u8, 0), pkt[1]);
    // The kernel computes the ICMPv6 checksum (incl. pseudo-header) on send
    // for a raw socket -- this function must never fill it in itself.
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, pkt[2..4], .big));
    try testing.expectEqual(@as(u16, 0x5678), std.mem.readInt(u16, pkt[4..6], .big));
    try testing.expectEqual(@as(u16, 0x0002), std.mem.readInt(u16, pkt[6..8], .big));
    try testing.expectEqual(@as(usize, 8 + 2), pkt.len);
    try testing.expectEqualStrings("v6", pkt[8..]);
}

test "formatSrcIp: IPv4 renders as plain dotted-decimal" {
    const allocator = testing.allocator;
    const addr = std.net.Address.parseIp4("192.168.1.5", 0) catch unreachable;
    const s = formatSrcIp(allocator, addr).?;
    defer allocator.free(s);
    try testing.expectEqualStrings("192.168.1.5", s);
}

test "formatSrcIp: IPv6 renders as a bare address, not a debug struct dump" {
    // Regression test for the documented {any}-vs-{f} bug: formatting a
    // std.net.Address with {any} bypasses its custom format method and
    // dumps raw struct fields (e.g. ".any = .{ .family = 10, ... }")
    // instead of a real address -- this must never resurface.
    const allocator = testing.allocator;
    const addr = std.net.Address.parseIp6("2001:db8::1", 0) catch unreachable;
    const s = formatSrcIp(allocator, addr).?;
    defer allocator.free(s);
    try testing.expectEqualStrings("2001:db8::1", s);
    try testing.expect(std.mem.indexOf(u8, s, "family") == null);
    try testing.expect(std.mem.indexOf(u8, s, "[") == null);
}

test "registerActiveTest/stopForRestart: the old run's generation reads as stale immediately, before any replacement registers" {
    // Regression test for the exact race stopForRestart's own doc comment
    // describes: without the pre-bump, a same-test_id restart could let the
    // old worker thread's stale sendComplete() slip through and mark the
    // test "completed" while a new generation is still streaming results
    // under the same ID.
    init(std.heap.page_allocator);
    const id = "mtr-test-restart-race";

    const gen1 = registerActiveTest(id).?;
    try testing.expectEqual(@as(u64, 1), gen1);
    try testing.expect(isTestActive(id, gen1));
    try testing.expect(isCurrentGeneration(id, gen1));

    stopForRestart(id);

    // Stale immediately -- no replacement has registered yet.
    try testing.expect(!isCurrentGeneration(id, gen1));
    try testing.expect(!isTestActive(id, gen1));

    const gen2 = registerActiveTest(id).?;
    try testing.expect(gen2 > gen1);
    try testing.expect(isCurrentGeneration(id, gen2));
    try testing.expect(isTestActive(id, gen2));
}

test "stop (a genuine, non-restart stop) does not bump the generation -- the worker's own completion still sends normally" {
    init(std.heap.page_allocator);
    const id = "mtr-test-plain-stop";

    const gen1 = registerActiveTest(id).?;
    stop(id);

    // Removed from the running set, but NOT made stale: a real stop (not a
    // restart) means the worker really is finishing, and its own eventual
    // sendComplete() must still be allowed through.
    try testing.expect(!isTestActive(id, gen1));
    try testing.expect(isCurrentGeneration(id, gen1));
}

test "unregisterActiveTest: never clears a generation counter a newer run has already bumped" {
    init(std.heap.page_allocator);
    const id = "mtr-test-unregister-race";

    const gen1 = registerActiveTest(id).?;
    stopForRestart(id); // bumps to gen2, simulating a restart racing ahead

    // The old worker's own cleanup path calls unregisterActiveTest with its
    // now-stale generation -- this must be a no-op against g_generations.
    unregisterActiveTest(id, gen1);
    try testing.expect(isCurrentGeneration(id, gen1 + 1));

    // Once the (only) call carrying the actually-current generation runs,
    // the counter is cleared for real.
    unregisterActiveTest(id, gen1 + 1);
    try testing.expect(!isCurrentGeneration(id, gen1 + 1));
}

test "appendActiveTestIds: only active runs are included, comma-joined with no trailing separator" {
    init(std.heap.page_allocator);
    const id_a = "mtr-test-append-active";
    const id_b = "mtr-test-append-inactive";

    _ = registerActiveTest(id_a).?;
    const gen_b = registerActiveTest(id_b).?;

    // Directly deactivate id_b's own entry without touching any other
    // test's state (stopAll() would deactivate every entry ever registered
    // in this test binary, which would make this test's outcome depend on
    // run order).
    g_mutex.lock();
    for (g_running.items) |*it| {
        if (std.mem.eql(u8, it.id, id_b) and it.generation == gen_b) it.active = false;
    }
    g_mutex.unlock();

    // appendActiveTestIds grows `out` using g_allocator (page_allocator,
    // set by init() above), not necessarily the allocator the caller
    // otherwise uses -- deinit must match that.
    var out = std.ArrayList(u8){};
    defer out.deinit(std.heap.page_allocator);
    var first = true;
    try appendActiveTestIds(&out, &first);

    const s = out.items;
    try testing.expect(std.mem.indexOf(u8, s, "\"mtr-test-append-active\"") != null);
    try testing.expect(std.mem.indexOf(u8, s, id_b) == null);
    try testing.expect(!std.mem.endsWith(u8, s, ","));
}

fn makeHopHistoryFixture(allocator: std.mem.Allocator, hops: usize, samples_per_hop: u64) !struct {
    latencies: std.ArrayList(std.ArrayList(u64)),
    sent: std.ArrayList(u32),
} {
    var latencies = std.ArrayList(std.ArrayList(u64)){};
    var sent = std.ArrayList(u32){};
    for (0..hops) |_| {
        var lat = std.ArrayList(u64){};
        for (0..samples_per_hop) |i| try lat.append(allocator, i);
        try latencies.append(allocator, lat);
        try sent.append(allocator, @intCast(samples_per_hop));
    }
    return .{ .latencies = latencies, .sent = sent };
}

fn freeHopHistoryFixture(allocator: std.mem.Allocator, fixture: anytype) void {
    for (fixture.latencies.items) |*lat| lat.deinit(allocator);
    var latencies = fixture.latencies;
    latencies.deinit(allocator);
    var sent = fixture.sent;
    sent.deinit(allocator);
}

test "maybeResetHopHistory: no-op below the trim threshold, including cycle 0" {
    const allocator = testing.allocator;
    var fx = try makeHopHistoryFixture(allocator, 3, MTR_LATENCY_TRIM_CYCLES - 1);
    defer freeHopHistoryFixture(allocator, fx);

    // cycle 0 in particular must never trim -- nothing has accumulated yet,
    // and @rem(0, N) == 0 would otherwise wrongly match the threshold check.
    maybeResetHopHistory("test", 0, &fx.latencies, &fx.sent);
    for (fx.latencies.items) |lat| try testing.expectEqual(MTR_LATENCY_TRIM_CYCLES - 1, @as(i64, @intCast(lat.items.len)));

    maybeResetHopHistory("test", MTR_LATENCY_TRIM_CYCLES - 1, &fx.latencies, &fx.sent);
    for (fx.latencies.items) |lat| try testing.expectEqual(MTR_LATENCY_TRIM_CYCLES - 1, @as(i64, @intCast(lat.items.len)));
    for (fx.sent.items) |s| try testing.expectEqual(@as(u32, @intCast(MTR_LATENCY_TRIM_CYCLES - 1)), s);
}

test "maybeResetHopHistory: clears every hop's latencies and sent count exactly at the threshold" {
    const allocator = testing.allocator;
    var fx = try makeHopHistoryFixture(allocator, 4, @intCast(MTR_LATENCY_TRIM_CYCLES));
    defer freeHopHistoryFixture(allocator, fx);

    maybeResetHopHistory("test", MTR_LATENCY_TRIM_CYCLES, &fx.latencies, &fx.sent);

    for (fx.latencies.items) |lat| try testing.expectEqual(@as(usize, 0), lat.items.len);
    for (fx.sent.items) |s| try testing.expectEqual(@as(u32, 0), s);

    // A hop's per-cycle *capacity* is retained (clearRetainingCapacity, not
    // a fresh alloc/free each reset) -- appending right after a reset must
    // not require a fresh allocation to succeed.
    try fx.latencies.items[0].append(allocator, 42);
    try testing.expectEqual(@as(usize, 1), fx.latencies.items[0].items.len);
}

test "maybeResetHopHistory: also fires on a later exact multiple of the threshold" {
    const allocator = testing.allocator;
    var fx = try makeHopHistoryFixture(allocator, 2, @intCast(MTR_LATENCY_TRIM_CYCLES * 2));
    defer freeHopHistoryFixture(allocator, fx);

    maybeResetHopHistory("test", MTR_LATENCY_TRIM_CYCLES * 2, &fx.latencies, &fx.sent);
    for (fx.latencies.items) |lat| try testing.expectEqual(@as(usize, 0), lat.items.len);
    for (fx.sent.items) |s| try testing.expectEqual(@as(u32, 0), s);
}

test "parallel MTR: slotBySeq finds the in-flight probe of a hop and rejects stale or answered ones" {
    const S = MtrSlot(struct {});
    var slots = [_]S{.{}} ** 31;
    const cycle: u64 = 300;
    const seq: u16 = @intCast(@mod(cycle * 256 + 7, 65536));
    slots[7] = .{ .hop = 7, .seq = seq, .sent = true };
    try testing.expect(slotBySeq(S, &slots, seq) == &slots[7]);
    // Same hop, previous cycle: a late reply must not count.
    const stale: u16 = @intCast(@mod((cycle - 1) * 256 + 7, 65536));
    try testing.expect(slotBySeq(S, &slots, stale) == null);
    // Already answered.
    slots[7].done = true;
    try testing.expect(slotBySeq(S, &slots, seq) == null);
    // Hop beyond the slot table.
    try testing.expect(slotBySeq(S, &slots, 200) == null);
}

test "parallel MTR: a batch is settled once every probe up to the target hop has answered" {
    const S = MtrSlot(struct {});
    var slots = [_]S{.{}} ** 6;
    for (1..6) |h| slots[h] = .{ .hop = @intCast(h), .sent = true };
    try testing.expect(!batchSettled(S, slots[1..], lowestTargetHop(S, &slots)));
    // Hop 3 is the target; hops 1 and 2 still pending.
    slots[3].done = true;
    slots[3].is_target = true;
    try testing.expectEqual(@as(?u16, 3), lowestTargetHop(S, &slots));
    try testing.expect(!batchSettled(S, slots[1..], 3));
    slots[1].done = true;
    slots[2].done = true;
    // Hops 4 and 5 (past the target) never answered: they no longer matter.
    try testing.expect(batchSettled(S, slots[1..], 3));
    // Without a target every probe has to finish.
    try testing.expect(!batchSettled(S, slots[1..], null));
}

test "parallel MTR: slot.reply records once, keeps the first reply and frees extra addresses" {
    const S = MtrSlot(struct {});
    const pa = std.heap.page_allocator;
    var s = S{ .hop = 4, .sent = true, .start_ms = std.time.milliTimestamp() };
    s.reply(try pa.dupe(u8, "192.0.2.4"), false);
    s.reply(try pa.dupe(u8, "192.0.2.99"), true); // duplicate: ignored and freed
    try testing.expect(s.done and !s.is_target);
    try testing.expectEqualStrings("192.0.2.4", s.ip.?);
    s.reset();
    try testing.expect(s.ip == null and !s.done and !s.sent);
    // A slot that was never sent ignores replies.
    s.reply(try pa.dupe(u8, "192.0.2.5"), false);
    try testing.expect(!s.done and s.ip == null);
}

test "parallel MTR: ICMPv4 errors quoting a UDP probe are parsed with ports and sequence" {
    var pkt = [_]u8{0} ** 70;
    pkt[0] = 0x45; // outer IPv4, 20-byte header
    pkt[9] = 1;
    pkt[20] = 11; // Time Exceeded
    pkt[28] = 0x45; // quoted IPv4 header
    pkt[28 + 9] = 17; // UDP
    std.mem.writeInt(u16, pkt[48..50], 40001, .big); // source port
    std.mem.writeInt(u16, pkt[50..52], 33434, .big); // destination port
    std.mem.writeInt(u16, pkt[56..58], 0x1207, .big); // payload: sequence
    const e = parseIcmp4L4Error(&pkt).?;
    try testing.expect(e.time_exceeded and !e.port_unreachable);
    try testing.expectEqual(@as(u8, 17), e.proto);
    try testing.expectEqual(@as(u16, 40001), e.src_port);
    try testing.expectEqual(@as(u16, 33434), e.dst_port);
    try testing.expectEqual(@as(?u16, 0x1207), e.seq);
    // Echo replies and truncated packets are not L4 errors.
    pkt[20] = 0;
    try testing.expect(parseIcmp4L4Error(&pkt) == null);
    pkt[20] = 3;
    pkt[21] = 3;
    try testing.expect(parseIcmp4L4Error(&pkt).?.port_unreachable);
    try testing.expect(parseIcmp4L4Error(pkt[0..40]) == null);
}

test "parallel MTR: slotByPort matches source port and, when quoted, the sequence number" {
    const S = MtrSlot(struct { local_port: u16 = 0 });
    var slots = [_]S{.{}} ** 4;
    slots[1] = .{ .hop = 1, .seq = 0x0101, .sent = true, .data = .{ .local_port = 50000 } };
    slots[2] = .{ .hop = 2, .seq = 0x0102, .sent = true, .data = .{ .local_port = 50001 } };
    try testing.expect(slotByPort(S, &slots, 50001, null) == &slots[2]);
    try testing.expect(slotByPort(S, &slots, 50001, 0x0102) == &slots[2]);
    try testing.expect(slotByPort(S, &slots, 50001, 0x0101) == null);
    try testing.expect(slotByPort(S, &slots, 0, null) == null);
}

test "PtrCache: hits are reused, misses are retried only after PTR_RETRY_MS" {
    var c = PtrCache.init();
    defer c.deinit();
    const pa = std.heap.page_allocator;
    const now: i64 = 1_000_000;
    try testing.expect(c.needsLookup("192.0.2.1", now));
    c.store("192.0.2.1", try pa.dupe(u8, "r1.example.net"), now);
    try testing.expect(!c.needsLookup("192.0.2.1", now + PTR_RETRY_MS * 10));
    try testing.expectEqualStrings("r1.example.net", c.get("192.0.2.1").?);
    c.store("192.0.2.2", null, now);
    try testing.expect(!c.needsLookup("192.0.2.2", now + 1000));
    try testing.expect(c.needsLookup("192.0.2.2", now + PTR_RETRY_MS));
    try testing.expect(c.get("192.0.2.2") == null);
    // Re-storing replaces (and frees) the previous answer.
    c.store("192.0.2.1", try pa.dupe(u8, "r1b.example.net"), now);
    try testing.expectEqualStrings("r1b.example.net", c.get("192.0.2.1").?);
}

test "parallel MTR: a lost probe settles its slot without a reply" {
    const S = MtrSlot(struct {});
    var s = S{ .hop = 2, .sent = true };
    s.markLost();
    try testing.expect(s.done and s.lost and s.ip == null);
    // A reply after that is ignored (and its address freed).
    s.reply(try std.heap.page_allocator.dupe(u8, "192.0.2.2"), false);
    try testing.expect(s.lost and s.ip == null);
    s.reset();
    try testing.expect(!s.lost and !s.done);
}

test "MTR port blocks: concurrent runs get disjoint blocks, released blocks are reused" {
    var got: [PORT_BLOCKS]PortBlock = undefined;
    for (&got) |*b| b.* = reservePortBlock();
    for (got, 0..) |a, i| {
        try testing.expect(a.index != null);
        try testing.expect(a.base >= PORT_BLOCK_FIRST and a.base + 255 < PORT_BLOCK_FIRST + PORT_BLOCKS * PORT_BLOCK_SIZE);
        try testing.expectEqual(@as(u16, 0), (a.base - PORT_BLOCK_FIRST) % PORT_BLOCK_SIZE);
        for (got[i + 1 ..]) |b| try testing.expect(a.base != b.base);
    }
    // All taken: a shared block, not reserved, harmless to release.
    const extra = reservePortBlock();
    try testing.expect(extra.index == null);
    releasePortBlock(extra);
    releasePortBlock(got[7]);
    const again = reservePortBlock();
    try testing.expectEqual(got[7].base, again.base);
    releasePortBlock(again);
    for (got, 0..) |b, i| if (i != 7) releasePortBlock(b);
    for (g_port_blocks_used) |used| try testing.expect(!used);
}

test "batchSettledButSilent: only hops that never answered are not waited for" {
    const A = std.testing.allocator;
    var stats = try HopStats.init(A, 10);
    defer stats.deinit(A);
    const S = MtrSlot(struct {});
    var slots: [4]S = .{ .{}, .{}, .{}, .{} };
    for (&slots, 0..) |*s, i| {
        s.hop = @intCast(i);
        s.sent = true;
    }
    slots[0].sent = false;
    slots[1].done = true; // answered this cycle
    // Hop 2 never answered in two earlier cycles; hop 3 answered before.
    stats.sent.items[2] = 2;
    stats.sent.items[3] = 2;
    try stats.latencies.items[3].append(A, 12);
    try std.testing.expect(!batchSettled(S, slots[0..], null));
    try std.testing.expect(!batchSettledButSilent(S, slots[0..], null, &stats));
    slots[3].done = true;
    try std.testing.expect(!batchSettled(S, slots[0..], null));
    try std.testing.expect(batchSettledButSilent(S, slots[0..], null, &stats));
    // One cycle without an answer is not yet "silent".
    stats.sent.items[2] = 1;
    try std.testing.expect(!batchSettledButSilent(S, slots[0..], null, &stats));
}
