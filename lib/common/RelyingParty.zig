//! Representation of a relying party

const std = @import("std");
const cbor = @import("zbor");
const dt = @import("data_types.zig");

/// Relying party identifier
///
/// A relying party identifier is a valid domain string identifying the WebAuthn
/// Relying Party on whose behalf a given registration or authentication ceremony
/// is being performed.
///
/// TODO: 128 bytes should be enough but maybe we can also truncate the id as
/// described by the CTAP2 spec.
id: []const u8,
/// Name of the relying party
name: ?[]const u8 = null,

pub fn new(
    id: []const u8,
    name: ?[]const u8,
    allocator: std.mem.Allocator,
) !@This() {
    return .{
        .id = try allocator.dupe(u8, id),
        .name = if (name) |name_| try allocator.dupe(u8, name_) else null,
    };
}

pub fn copy(self: *const @This(), allocator: std.mem.Allocator) !@This() {
    return .{
        .id = try allocator.dupe(u8, self.id),
        .name = if (self.name) |v| try allocator.dupe(u8, v) else null,
    };
}

pub fn deinit(
    self: *const @This(),
    allocator: std.mem.Allocator,
) void {
    allocator.free(self.id);
    if (self.name) |name_| allocator.free(name_);
}

pub fn cborSettings() cbor.DataItem.Settings {
    return .{
        .field_settings = &.{
            .{
                .name = "id",
                .value_options = .{
                    .slice_serialization_type = .TextString,
                },
            },
            .{
                .name = "name",
                .value_options = .{
                    .slice_serialization_type = .TextString,
                },
            },
        },
    };
}

test "RelyingParty test #1" {
    const allocator = std.testing.allocator;

    const pkorg = try new("passkey.org", "Yubico Demo", allocator);
    defer pkorg.deinit(allocator);
    const expected = "\xa2\x62\x69\x64\x6b\x70\x61\x73\x73\x6b\x65\x79\x2e\x6f\x72\x67\x64\x6e\x61\x6d\x65\x6b\x59\x75\x62\x69\x63\x6f\x20\x44\x65\x6d\x6f";

    var arr = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer arr.deinit();

    try cbor.DataItem.encode(&arr.writer, pkorg, .{});

    try std.testing.expectEqualSlices(u8, expected, arr.written());

    var reader = std.Io.Reader.fixed(expected);
    var di = try cbor.DataItem.new(&reader);
    const pkorg2 = try di.decode(@This(), .{
        .allocator = allocator,
    });
    defer pkorg2.deinit(allocator);

    try std.testing.expectEqualStrings(pkorg.id, pkorg2.id);
    try std.testing.expectEqualStrings(pkorg.name.?, pkorg2.name.?);
}
