//! Response of a client pin command

const std = @import("std");

const cbor = @import("zbor");
const fido = @import("../../main.zig");
const dt = fido.common.dt;

/// Authenticator key agreement public key in COSE_Key format. This will
/// be used to establish a sharedSecret between platform and the authenticator.
keyAgreement: ?cbor.cose.Key = null,
/// Encrypted pinToken using sharedSecret to be used in
/// subsequent authenticatorMakeCredential and
/// authenticatorGetAssertion operations.
pinUvAuthToken: ?[]const u8 = null,
/// Number of PIN attempts remaining before lockout. This
/// is optionally used to show in UI when collecting the PIN in
/// Setting a new PIN, Changing existing PIN and Getting pinToken
/// from the authenticator flows.
pinRetries: ?u8 = null,
/// Present and true if the authenticator requires a power
/// cycle before any future PIN operation, false if no power cycle needed.
powerCycleState: ?bool = null,
/// Number of uv attempts remaining before lockout.
uvRetries: ?u8 = null,

pub fn deinit(
    self: *const @This(),
    allocator: std.mem.Allocator,
) void {
    if (self.keyAgreement) |v| v.deinit(allocator);
    if (self.pinUvAuthToken) |v| allocator.free(v);
}

pub fn cborSettings() cbor.DataItem.Settings {
    return .{
        .field_settings = &.{
            .{ .name = "keyAgreement", .field_options = .{ .alias = "1", .serialization_type = .Integer } },
            .{ .name = "pinUvAuthToken", .field_options = .{ .alias = "2", .serialization_type = .Integer } },
            .{ .name = "pinRetries", .field_options = .{ .alias = "3", .serialization_type = .Integer } },
            .{ .name = "powerCycleState", .field_options = .{ .alias = "4", .serialization_type = .Integer } },
            .{ .name = "uvRetries", .field_options = .{ .alias = "5", .serialization_type = .Integer } },
        },
    };
}

test "encode getUvRetries response" {
    const allocator = std.testing.allocator;

    const res = "\xa1\x05\x08";

    const response = @This(){
        .uvRetries = 8,
    };

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, response, .{});

    try std.testing.expectEqualSlices(u8, res, out.written());
}

test "encode getKeyAgreement response" {
    const allocator = std.testing.allocator;

    // {
    //  1: {
    //     1: 2,
    //     3: -25,
    //     -1: 1,
    //     -2: h'7bf1d4ea616cef10f498cf80d9036a47e32b0fe96a7d44563d950532be93b4bb',
    //     -3: h'f99ef474b5a74aba20cfb95f6988a779da24982b0b9663c96dfb08dbdde1d7eb'
    //   }
    // }
    const res = "\xa1\x01\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20\x7b\xf1\xd4\xea\x61\x6c\xef\x10\xf4\x98\xcf\x80\xd9\x03\x6a\x47\xe3\x2b\x0f\xe9\x6a\x7d\x44\x56\x3d\x95\x05\x32\xbe\x93\xb4\xbb\x22\x58\x20\xf9\x9e\xf4\x74\xb5\xa7\x4a\xba\x20\xcf\xb9\x5f\x69\x88\xa7\x79\xda\x24\x98\x2b\x0b\x96\x63\xc9\x6d\xfb\x08\xdb\xdd\xe1\xd7\xeb";

    const response = @This(){
        .keyAgreement = .{
            .kty = .Ec2,
            .alg = .EcdhEsHkdf256,
            .crv = .P256,
            .x = try allocator.dupe(u8, "\x7b\xf1\xd4\xea\x61\x6c\xef\x10\xf4\x98\xcf\x80\xd9\x03\x6a\x47\xe3\x2b\x0f\xe9\x6a\x7d\x44\x56\x3d\x95\x05\x32\xbe\x93\xb4\xbb"),
            .y = try allocator.dupe(u8, "\xf9\x9e\xf4\x74\xb5\xa7\x4a\xba\x20\xcf\xb9\x5f\x69\x88\xa7\x79\xda\x24\x98\x2b\x0b\x96\x63\xc9\x6d\xfb\x08\xdb\xdd\xe1\xd7\xeb"),
        },
    };
    defer response.deinit(allocator);

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, response, .{});

    try std.testing.expectEqualSlices(u8, res, out.written());
}

test "decode getKeyAgreement response" {
    const allocator = std.testing.allocator;

    const res = "\xa1\x01\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20\x7b\xf1\xd4\xea\x61\x6c\xef\x10\xf4\x98\xcf\x80\xd9\x03\x6a\x47\xe3\x2b\x0f\xe9\x6a\x7d\x44\x56\x3d\x95\x05\x32\xbe\x93\xb4\xbb\x22\x58\x20\xf9\x9e\xf4\x74\xb5\xa7\x4a\xba\x20\xcf\xb9\x5f\x69\x88\xa7\x79\xda\x24\x98\x2b\x0b\x96\x63\xc9\x6d\xfb\x08\xdb\xdd\xe1\xd7\xeb";

    var reader = std.Io.Reader.fixed(res);
    var di = try cbor.DataItem.new(&reader);

    const decoded = try di.decode(@This(), .{
        .allocator = allocator,
    });
    defer decoded.deinit(allocator);

    try std.testing.expectEqual(cbor.cose.KeyType.Ec2, decoded.keyAgreement.?.kty);
    try std.testing.expectEqual(cbor.cose.Algorithm.EcdhEsHkdf256, decoded.keyAgreement.?.alg);
    try std.testing.expectEqual(cbor.cose.Curve.P256, decoded.keyAgreement.?.crv);
    try std.testing.expectEqualSlices(u8, "\x7b\xf1\xd4\xea\x61\x6c\xef\x10\xf4\x98\xcf\x80\xd9\x03\x6a\x47\xe3\x2b\x0f\xe9\x6a\x7d\x44\x56\x3d\x95\x05\x32\xbe\x93\xb4\xbb", decoded.keyAgreement.?.x.?);
    try std.testing.expectEqualSlices(u8, "\xf9\x9e\xf4\x74\xb5\xa7\x4a\xba\x20\xcf\xb9\x5f\x69\x88\xa7\x79\xda\x24\x98\x2b\x0b\x96\x63\xc9\x6d\xfb\x08\xdb\xdd\xe1\xd7\xeb", decoded.keyAgreement.?.y.?);
}

test "decode getPinUvAuthTokenUsingUvWithPermissionsetUvRetries response" {
    const allocator = std.testing.allocator;

    const res = "\xa1\x02\x58\x30\x0f\x01\x20\xd6\x3f\x91\x1e\x4d\x02\x9d\xd6\x39\xf1\x4e\xa5\x6d\x05\xf6\x65\x29\xbc\x9f\xf5\xdb\x4a\x3e\xd8\xa3\x49\xfd\xcc\xfc\x46\x21\x38\x8f\xb0\x7e\x21\xdf\x03\x61\x42\x7b\xcf\x28\xe3\x1b";

    var reader = std.Io.Reader.fixed(res);
    var di = try cbor.DataItem.new(&reader);

    const decoded = try di.decode(@This(), .{
        .allocator = allocator,
    });
    defer decoded.deinit(allocator);

    try std.testing.expectEqualSlices(u8, "\x0f\x01\x20\xd6\x3f\x91\x1e\x4d\x02\x9d\xd6\x39\xf1\x4e\xa5\x6d\x05\xf6\x65\x29\xbc\x9f\xf5\xdb\x4a\x3e\xd8\xa3\x49\xfd\xcc\xfc\x46\x21\x38\x8f\xb0\x7e\x21\xdf\x03\x61\x42\x7b\xcf\x28\xe3\x1b", decoded.pinUvAuthToken.?);
}

test "encode getPinUvAuthTokenUsingUvWithPermissionsetUvRetries response" {
    const allocator = std.testing.allocator;

    const res = "\xa1\x02\x58\x30\x0f\x01\x20\xd6\x3f\x91\x1e\x4d\x02\x9d\xd6\x39\xf1\x4e\xa5\x6d\x05\xf6\x65\x29\xbc\x9f\xf5\xdb\x4a\x3e\xd8\xa3\x49\xfd\xcc\xfc\x46\x21\x38\x8f\xb0\x7e\x21\xdf\x03\x61\x42\x7b\xcf\x28\xe3\x1b";

    const response = @This(){
        .pinUvAuthToken = try allocator.dupe(u8, "\x0f\x01\x20\xd6\x3f\x91\x1e\x4d\x02\x9d\xd6\x39\xf1\x4e\xa5\x6d\x05\xf6\x65\x29\xbc\x9f\xf5\xdb\x4a\x3e\xd8\xa3\x49\xfd\xcc\xfc\x46\x21\x38\x8f\xb0\x7e\x21\xdf\x03\x61\x42\x7b\xcf\x28\xe3\x1b"),
    };
    defer response.deinit(allocator);

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, response, .{});

    try std.testing.expectEqualSlices(u8, res, out.written());
}
