// SPDX-License-Identifier: MIT
// Copyright (c) 2026 CodePros

const std = @import("std");
const geode = @import("geode_client");
const config = @import("config.zig");

// The process owns these strings. main sets this once before starting any
// workers. The database configuration and all benchmark reports stay public.
var assignment: ?Assignment = null;

const Assignment = struct {
    host: []const u8,
    port: u16,
    transport: config.TransportProfile,
    tenant: []const u8,
    user: []const u8,
    password: []const u8,

    fn read(env: *const std.process.Environ.Map) !?Assignment {
        const host = env.get("GRAPHBENCH_GEODE_HOST");
        const port = env.get("GRAPHBENCH_GEODE_PORT");
        const mode = env.get("GRAPHBENCH_GEODE_TRANSPORT");
        const tenant = env.get("GRAPHBENCH_GEODE_TENANT");
        const user = env.get("GRAPHBENCH_GEODE_USER");
        const password = env.get("GRAPHBENCH_GEODE_PASSWORD");
        if (host == null and port == null and mode == null and tenant == null and user == null and password == null) return null;
        const result: Assignment = .{
            .host = host orelse return error.IncompleteAssignment,
            .port = std.fmt.parseInt(u16, port orelse return error.IncompleteAssignment, 10) catch return error.IncompleteAssignment,
            .transport = std.meta.stringToEnum(config.TransportProfile, mode orelse return error.IncompleteAssignment) orelse return error.IncompleteAssignment,
            .tenant = tenant orelse return error.IncompleteAssignment,
            .user = user orelse return error.IncompleteAssignment,
            .password = password orelse return error.IncompleteAssignment,
        };
        if (result.host.len == 0 or result.port == 0 or result.tenant.len == 0 or result.user.len == 0 or result.password.len == 0) return error.IncompleteAssignment;
        return result;
    }
};

pub fn configure(env: *const std.process.Environ.Map) !void {
    assignment = try Assignment.read(env);
}

fn newClient(allocator: std.mem.Allocator, db: config.DbConfig, profile: ?Assignment) !geode.GeodeClient {
    const insecure = db.transport == .quic_tls_insecure;
    const identity = profile orelse return geode.GeodeClient.init(allocator, db.host, db.port, insecure, "", "");
    if (!std.mem.eql(u8, db.host, identity.host) or db.port != identity.port or db.transport != identity.transport or db.auth_token_env != null) return error.AssignmentMismatch;
    var client = try geode.GeodeClient.init(allocator, db.host, db.port, insecure, identity.user, identity.password);
    errdefer client.deinit();
    client.tenant = try allocator.dupe(u8, identity.tenant);
    return client;
}

pub fn connect(allocator: std.mem.Allocator, db: config.DbConfig) !geode.GeodeClient {
    var client = try newClient(allocator, db, assignment);
    errdefer client.deinit();
    try client.connect();
    try client.sendHello();
    return client;
}

test "the loader and workers use a complete assignment for one destination" {
    const a = std.testing.allocator;
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try std.testing.expect(try Assignment.read(&env) == null);
    try env.put("GRAPHBENCH_GEODE_USER", "bench");
    try std.testing.expectError(error.IncompleteAssignment, Assignment.read(&env));
    try env.put("GRAPHBENCH_GEODE_HOST", "fixture.test");
    try env.put("GRAPHBENCH_GEODE_PORT", "3141");
    try env.put("GRAPHBENCH_GEODE_TRANSPORT", "quic_tls_strict");
    try env.put("GRAPHBENCH_GEODE_TENANT", "river");
    try env.put("GRAPHBENCH_GEODE_PASSWORD", "fixture");
    const profile = (try Assignment.read(&env)).?;
    var db = config.DbConfig{ .host = "fixture.test", .port = 3141, .transport = .quic_tls_strict, .auth_token_env = null, .timeout_ms = 30000 };
    var c = try newClient(a, db, profile);
    defer c.deinit();
    try std.testing.expectEqualStrings("bench", c.username);
    try std.testing.expectEqualStrings("river", c.tenant.?);
    db.transport = .quic_tls_insecure;
    try std.testing.expectError(error.AssignmentMismatch, newClient(a, db, profile));
    db.transport = .quic_tls_strict;
    db.port = 3142;
    try std.testing.expectError(error.AssignmentMismatch, newClient(a, db, profile));
    db.port = 3141;
    db.host = "other.test";
    try std.testing.expectError(error.AssignmentMismatch, newClient(a, db, profile));
    try env.put("GRAPHBENCH_GEODE_PORT", "0");
    try std.testing.expectError(error.IncompleteAssignment, Assignment.read(&env));
}
