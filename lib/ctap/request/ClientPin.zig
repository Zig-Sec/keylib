//! Parameters of the client pin command

const std = @import("std");
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

const cbor = @import("zbor");
const fido = @import("../../main.zig");
const dt = fido.common.dt;

const PinProtocol = fido.ctap.pinuv.common.PinProtocol;
const SubCommand = fido.ctap.pinuv.common.SubCommand;

/// pinUvAuthProtocol: PIN protocol version chosen by the client.
pinUvAuthProtocol: ?PinProtocol = null,
/// subCommand: The authenticator Client PIN sub command currently
/// being requested.
subCommand: SubCommand,
/// keyAgreement: Public key of platformKeyAgreementKey. The
/// COSE_Key-encoded public key MUST contain the optional "alg"
/// parameter and MUST NOT contain any other optional parameters.
/// The "alg" parameter MUST contain a COSEAlgorithmIdentifier value.
keyAgreement: ?cbor.cose.Key = null,
/// pinUvAuth: HMAC-SHA-256 of encrypted contents
/// using sharedSecret. See Setting a new PIN, Changing existing
/// PIN and Getting pinToken from the authenticator for more details.
pinUvAuthParam: ?[]const u8 = null,
/// newPinEnc: Encrypted new PIN using sharedSecret. Encryption is
/// done over UTF-8 representation of new PIN.
newPinEnc: ?[]const u8 = null,
/// pinHashEnc: Encrypted SHA-256 of PIN using sharedSecret.
pinHashEnc: ?[]const u8 = null,
/// permissions: Bitfield of permissions. If present, MUST NOT be 0.
permissions: ?u32 = null,
/// rpId: The RP ID to assign as the permissions RP ID.
rpId: ?[]const u8 = null,

pub fn deinit(
    self: *const @This(),
    allocator: std.mem.Allocator,
) void {
    if (self.keyAgreement) |v| v.deinit(allocator);
    if (self.pinUvAuthParam) |v| allocator.free(v);
    if (self.newPinEnc) |v| allocator.free(v);
    if (self.pinHashEnc) |v| allocator.free(v);
    if (self.rpId) |v| allocator.free(v);
}

pub fn cborSettings() cbor.DataItem.Settings {
    return .{
        .field_settings = &.{
            .{ .name = "pinUvAuthProtocol", .field_options = .{ .alias = "1", .serialization_type = .Integer }, .value_options = .{ .enum_serialization_type = .Integer } },
            .{ .name = "subCommand", .field_options = .{ .alias = "2", .serialization_type = .Integer }, .value_options = .{ .enum_serialization_type = .Integer } },
            .{ .name = "keyAgreement", .field_options = .{ .alias = "3", .serialization_type = .Integer } },
            .{ .name = "pinUvAuthParam", .field_options = .{ .alias = "4", .serialization_type = .Integer } },
            .{ .name = "newPinEnc", .field_options = .{ .alias = "5", .serialization_type = .Integer } },
            .{ .name = "pinHashEnc", .field_options = .{ .alias = "6", .serialization_type = .Integer } },
            .{ .name = "permissions", .field_options = .{ .alias = "9", .serialization_type = .Integer } },
            .{ .name = "rpId", .field_options = .{ .alias = "10", .serialization_type = .Integer }, .value_options = .{ .slice_serialization_type = .TextString } },
        },
    };
}

pub fn mcPermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x01 != 0 else false;
}

pub fn gaPermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x02 != 0 else false;
}

pub fn cmPermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x04 != 0 else false;
}

pub fn bePermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x08 != 0 else false;
}

pub fn lbwPermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x10 != 0 else false;
}

pub fn acfgPermissionSet(self: *const @This()) bool {
    return if (self.permissions) |p| p & 0x20 != 0 else false;
}

test "decode getUvRetries request" {
    const req = "\xa2\x01\x02\x02\x07";

    var reader = std.Io.Reader.fixed(req);
    var di = try cbor.DataItem.new(&reader);

    const decoded_request = try di.decode(@This(), .{});

    try std.testing.expectEqual(PinProtocol.V2, decoded_request.pinUvAuthProtocol);
    try std.testing.expectEqual(SubCommand.getUVRetries, decoded_request.subCommand);
}

test "encode getUvRetries request" {
    const allocator = std.testing.allocator;

    const req = "\xa2\x01\x02\x02\x07";

    const request = @This(){
        .pinUvAuthProtocol = .V2,
        .subCommand = .getUVRetries,
    };

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, request, .{});

    try std.testing.expectEqualSlices(u8, req, out.written());
}

test "decode getPinUvAuthTokenUsingUvWithPermissions request" {
    const allocator = std.testing.allocator;

    const req = "\xa5\x01\x02\x02\x06\x03\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20\xf5\xdc\x80\x16\xaf\xb1\xd5\xa1\x09\xd6\x54\x9f\xc7\x7a\x50\x4a\x40\x36\x56\x59\x02\x75\x16\xf5\x33\xa2\xfd\x76\x19\x26\xf1\xbe\x22\x58\x20\x4f\x53\x7d\xb4\x8a\x7e\xaa\x21\xdb\x64\xcd\xe9\xf9\x78\xb6\x2a\x96\x1f\x96\x08\x29\x3e\x3c\x53\x6d\xc9\xb5\x4e\x01\xf1\x6a\x30\x09\x03\x0a\x78\x2e\x77\x65\x62\x61\x75\x74\x68\x6e\x2d\x70\x61\x73\x73\x6b\x65\x79\x73\x2d\x70\x72\x66\x2d\x64\x65\x6d\x6f\x2e\x65\x78\x70\x6c\x6f\x72\x65\x2e\x63\x6f\x72\x62\x61\x64\x6f\x2e\x63\x6f\x6d";

    var reader = std.Io.Reader.fixed(req);
    var di = try cbor.DataItem.new(&reader);

    const decoded_request = try di.decode(@This(), .{
        .allocator = allocator,
    });
    defer decoded_request.deinit(allocator);

    try std.testing.expectEqual(PinProtocol.V2, decoded_request.pinUvAuthProtocol);
    try std.testing.expectEqual(SubCommand.getPinUvAuthTokenUsingUvWithPermissions, decoded_request.subCommand);
    try std.testing.expectEqual(cbor.cose.KeyType.Ec2, decoded_request.keyAgreement.?.kty);
    try std.testing.expectEqual(cbor.cose.Algorithm.EcdhEsHkdf256, decoded_request.keyAgreement.?.alg);
    try std.testing.expectEqual(cbor.cose.Curve.P256, decoded_request.keyAgreement.?.crv);
    try std.testing.expectEqualSlices(u8, "\xf5\xdc\x80\x16\xaf\xb1\xd5\xa1\x09\xd6\x54\x9f\xc7\x7a\x50\x4a\x40\x36\x56\x59\x02\x75\x16\xf5\x33\xa2\xfd\x76\x19\x26\xf1\xbe", decoded_request.keyAgreement.?.x.?);
    try std.testing.expectEqualSlices(u8, "\x4f\x53\x7d\xb4\x8a\x7e\xaa\x21\xdb\x64\xcd\xe9\xf9\x78\xb6\x2a\x96\x1f\x96\x08\x29\x3e\x3c\x53\x6d\xc9\xb5\x4e\x01\xf1\x6a\x30", decoded_request.keyAgreement.?.y.?);
    try std.testing.expectEqual(@as(u32, 3), decoded_request.permissions.?);
    try std.testing.expectEqualStrings("webauthn-passkeys-prf-demo.explore.corbado.com", decoded_request.rpId.?);
}

test "encode getPinUvAuthTokenUsingUvWithPermissionsetUvRetries request" {
    const allocator = std.testing.allocator;

    const req = "\xa5\x01\x02\x02\x06\x03\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20\xf5\xdc\x80\x16\xaf\xb1\xd5\xa1\x09\xd6\x54\x9f\xc7\x7a\x50\x4a\x40\x36\x56\x59\x02\x75\x16\xf5\x33\xa2\xfd\x76\x19\x26\xf1\xbe\x22\x58\x20\x4f\x53\x7d\xb4\x8a\x7e\xaa\x21\xdb\x64\xcd\xe9\xf9\x78\xb6\x2a\x96\x1f\x96\x08\x29\x3e\x3c\x53\x6d\xc9\xb5\x4e\x01\xf1\x6a\x30\x09\x03\x0a\x78\x2e\x77\x65\x62\x61\x75\x74\x68\x6e\x2d\x70\x61\x73\x73\x6b\x65\x79\x73\x2d\x70\x72\x66\x2d\x64\x65\x6d\x6f\x2e\x65\x78\x70\x6c\x6f\x72\x65\x2e\x63\x6f\x72\x62\x61\x64\x6f\x2e\x63\x6f\x6d";

    const request = @This(){
        .pinUvAuthProtocol = .V2,
        .subCommand = .getPinUvAuthTokenUsingUvWithPermissions,
        .keyAgreement = .{
            .kty = .Ec2,
            .alg = .EcdhEsHkdf256,
            .crv = .P256,
            .x = try allocator.dupe(u8, "\xf5\xdc\x80\x16\xaf\xb1\xd5\xa1\x09\xd6\x54\x9f\xc7\x7a\x50\x4a\x40\x36\x56\x59\x02\x75\x16\xf5\x33\xa2\xfd\x76\x19\x26\xf1\xbe"),
            .y = try allocator.dupe(u8, "\x4f\x53\x7d\xb4\x8a\x7e\xaa\x21\xdb\x64\xcd\xe9\xf9\x78\xb6\x2a\x96\x1f\x96\x08\x29\x3e\x3c\x53\x6d\xc9\xb5\x4e\x01\xf1\x6a\x30"),
        },
        .permissions = 3,
        .rpId = try allocator.dupe(u8, "webauthn-passkeys-prf-demo.explore.corbado.com"),
    };
    defer request.deinit(allocator);

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, request, .{});

    try std.testing.expectEqualSlices(u8, req, out.written());
}
