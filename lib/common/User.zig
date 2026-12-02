//! Representation of a user

const std = @import("std");
const cbor = @import("zbor");
const dt = @import("data_types.zig");

/// The user handle of the user account. A user handle is an opaque byte
/// sequence with a maximum size of 64 bytes, and is not meant to be
/// displayed to the user.
id: []const u8,
/// A human-palatable identifier for a user account. It is intended only for
/// display, i.e., aiding the user in determining the difference between user
/// accounts with similar displayNames. For example, "alexm",
/// "alex.mueller@example.com" or "+14255551234".
name: ?[]const u8 = null,
/// A human-palatable name for the user account, intended only for display.
/// For example, "Alex Müller" or "田中倫". The Relying Party SHOULD let
/// the user choose this, and SHOULD NOT restrict the choice more than necessary.
displayName: ?[]const u8 = null,

pub fn new(
    id: []const u8,
    name: ?[]const u8,
    displayName: ?[]const u8,
    allocator: std.mem.Allocator,
) !@This() {
    return .{
        .id = try allocator.dupe(u8, id),
        .name = if (name) |v| try allocator.dupe(u8, v) else null,
        .displayName = if (displayName) |v| try allocator.dupe(u8, v) else null,
    };
}

pub fn copy(self: *const @This(), allocator: std.mem.Allocator) !@This() {
    return .{
        .id = try allocator.dupe(u8, self.id),
        .name = if (self.name) |v| try allocator.dupe(u8, v) else null,
        .displayName = if (self.displayName) |v| try allocator.dupe(u8, v) else null,
    };
}

pub fn deinit(
    self: *const @This(),
    allocator: std.mem.Allocator,
) void {
    allocator.free(self.id);
    if (self.name) |name_| allocator.free(name_);
    if (self.displayName) |name_| allocator.free(name_);
}

pub fn cborSettings() cbor.DataItem.Settings {
    return .{
        .field_settings = &.{
            .{
                .name = "id",
                .value_options = .{
                    .slice_serialization_type = .ByteString,
                },
            },
            .{
                .name = "name",
                .value_options = .{
                    .slice_serialization_type = .TextString,
                },
            },
            .{
                .name = "displayName",
                .value_options = .{
                    .slice_serialization_type = .TextString,
                },
            },
        },
    };
}

pub fn getName(self: *const @This()) []const u8 {
    if (self.displayName) |dn| return dn;
    if (self.name) |n| return n;
    return "";
}

test "User test #1" {
    const allocator = std.testing.allocator;

    const klaus = try new(
        "\x0c\x43\x0e\xff\xff\x5f\x5f\x5f\x44\x45\x4d\x4f",
        "klaus",
        "klaus",
        allocator,
    );
    defer klaus.deinit(allocator);

    const expected = "\xa3\x62\x69\x64\x4c\x0c\x43\x0e\xff\xff\x5f\x5f\x5f\x44\x45\x4d\x4f\x64\x6e\x61\x6d\x65\x65\x6b\x6c\x61\x75\x73\x6b\x64\x69\x73\x70\x6c\x61\x79\x4e\x61\x6d\x65\x65\x6b\x6c\x61\x75\x73";

    var arr = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer arr.deinit();

    try cbor.DataItem.encode(&arr.writer, klaus, .{});

    try std.testing.expectEqualSlices(u8, expected, arr.written());

    var reader = std.Io.Reader.fixed(expected);
    var di = try cbor.DataItem.new(&reader);
    const klaus2 = try di.decode(@This(), .{
        .allocator = allocator,
    });
    defer klaus2.deinit(allocator);

    try std.testing.expectEqualStrings(klaus.id, klaus2.id);
    try std.testing.expectEqualStrings(klaus.name.?, klaus2.name.?);
    try std.testing.expectEqualStrings(klaus.displayName.?, klaus2.displayName.?);
}
