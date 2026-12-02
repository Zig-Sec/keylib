//! The authenticatorMakeCredential response structure contains an attestation object
//! plus additional information
//!
//! ```
//! // ATTESTATION OBJECT
/// ________________________________________________________
/// | "fmt": "fido-u2f" | "attStmt": ... | "authData": ... |
/// --------------------------------------------------------
///                             |               |
///  ----------------------------               V
///  |
///  |     32 bytes      1        4            var             var
///  |  ____________________________________________________________
///  |  | RP ID hash | FLAGS | COUNTER | ATTESTED CRED. DATA | EXT |
///  |  ------------------------------------------------------------
///  |                    |                      |
///  |                    V                      |
///  |          _____________________            |
///  |          |ED|AT|0|0|0|UV|0|UP|            |
///  |          ---------------------            |
///  |                                           V
///  |          _______________________________________________
///  |          | AAGUID | L | CREDENTIAL ID | CRED. PUB. KEY |
///  |          -----------------------------------------------
///  |           16 bytes  2        L          var len (COSE key)
///  |
///  V                      __________________________________
/// if Basic or Privacy CA: |"alg": ...|"sig": ...|"x5c": ...|
///                         ----------------------------------
///                         _______________________________________
/// if ECDAA:               |"alg": ...|"sig": ...|"ecdaaKeyId": ..|
/// ```
const std = @import("std");
const cbor = @import("zbor");
const fido = @import("../../main.zig");

const AttestationStatementFormatIdentifiers = fido.common.AttestationStatementFormatIdentifiers;
const AuthenticatorData = fido.common.AuthenticatorData;
const AttestationStatement = fido.common.AttestationStatement;

const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

/// The attestation statement format identifier
fmt: AttestationStatementFormatIdentifiers,
/// Authenticator data
authData: AuthenticatorData,
/// Attestation statement
attStmt: AttestationStatement,
/// Indicates whether an enterprise attestation was returned for this credential.
/// If epAtt is absent or present and set to false, then an enterprise attestation
/// was not returned. If epAtt is present and set to true, then an enterprise
/// attestation was returned
epAtt: ?bool = null,
/// Contains the largeBlobKey for the credential, if requested with the largeBlobKey
/// extension
largeBlobKey: ?[]const u8 = null,

pub fn deinit(self: *const @This(), allocator: std.mem.Allocator) void {
    self.authData.deinit(allocator);
    self.attStmt.deinit(allocator);
    if (self.largeBlobKey) |k| allocator.free(k);
}

pub fn toAttestationObject(
    self: *const @This(),
    allocator: std.mem.Allocator,
) ![]const u8 {
    const AO = struct {
        fmt: AttestationStatementFormatIdentifiers,
        attStmt: AttestationStatement,
        authData: []const u8,
    };

    // Encode authData which is not CBOR
    var ad = std.Io.Writer.Allocating.init(allocator);
    defer ad.deinit();
    try self.authData.encode(&ad.writer);

    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();

    try cbor.DataItem.encode(
        &out.writer,
        AO{
            .fmt = self.fmt,
            .attStmt = self.attStmt,
            .authData = ad.written(),
        },
        .{},
    );

    return try out.toOwnedSlice();
}

pub fn cborEncode(self: *const @This(), out: *std.Io.Writer, options: cbor.DataItem.EncodeOptions) !void {
    const allocator = options.allocator orelse return error.OutOfMemory;

    var l: usize = 3;
    if (self.epAtt != null) l += 1;
    if (self.largeBlobKey != null) l += 1;

    try cbor.DataItem.writeMap(out, l);
    {
        // fmt
        try cbor.DataItem.writeInt(out, 1);
        try cbor.DataItem.encode(out, self.fmt, .{});

        // authData
        try cbor.DataItem.writeInt(out, 2);
        var ad = std.Io.Writer.Allocating.init(allocator);
        defer ad.deinit();
        try self.authData.encode(&ad.writer);
        try cbor.DataItem.writeByteString(out, ad.written());

        // attStmt
        try cbor.DataItem.writeInt(out, 3);
        try cbor.DataItem.encode(out, self.attStmt, options);

        if (self.epAtt) |epAtt| {
            try cbor.DataItem.writeInt(out, 4);
            try cbor.DataItem.encode(out, epAtt, options);
        }

        if (self.largeBlobKey) |lbk| {
            try cbor.DataItem.writeInt(out, 5);
            try cbor.DataItem.writeByteString(out, lbk);
        }
    }
}

pub fn cborDecode(
    di: cbor.DataItem,
    options: cbor.DataItem.DecodeOptions,
) cbor.DataItem.DecodeError!@This() {
    if (di.getMajorType() != .Map) return error.UnsupportedType;
    if (di.isIndef()) return error.UnsupportedType;

    const a = options.allocator orelse return error.AllocatorRequired;

    var fmt: ?AttestationStatementFormatIdentifiers = null;
    var authData: ?AuthenticatorData = null;
    if (authData) |v| v.deinit(a);
    var attStmt: ?AttestationStatement = null;
    if (attStmt) |v| v.deinit(a);
    var epAtt: ?bool = null;
    var largeBlobKey: ?[]const u8 = null;
    if (largeBlobKey) |v| a.free(v);

    const len = try di.getLength();

    var i: usize = 0;
    while (i < len) : (i += 1) {
        const key = try di.next();
        if (key.getType() != .Int) return error.InvalidKeyType;

        const key__ = try key.getInt();
        if (key__ > std.math.maxInt(i64)) return error.Overflow;
        const key_: i64 = @as(i64, @intCast(key__)); // see https://codeberg.org/ziglang/zig/issues/37724

        const value = try di.next();

        switch (key_) {
            // fmt
            1 => {
                fmt = try value.decode(AttestationStatementFormatIdentifiers, options);
            },
            // authData
            2 => {
                var buffer: [1024]u8 = @splat(0);
                const slen = try value.getLength();
                if (slen > buffer[0..].len) return error.BufferTooSmall;
                _ = try value.getStringSliceStrict(buffer[0..slen]);

                var reader = std.Io.Reader.fixed(buffer[0..slen]);
                authData = try AuthenticatorData.decode(&reader, a);

                //var reader = std.Io.Reader.fixed(buffer[0..slen]);
                //var ad_di = try cbor.DataItem.new(&reader);
                //authData = try ad_di.decode(AuthenticatorData, options);
            },
            // attStmt
            3 => {
                attStmt = try value.decode(AttestationStatement, options);
            },
            // epAtt
            4 => {
                epAtt = try value.decode(bool, options);
            },
            // largeBlobKey
            5 => {
                largeBlobKey = try value.getStringAlloc(a);
            },
            else => return error.UnknownField,
        }
    }

    return .{
        .fmt = fmt orelse return error.MissingField,
        .authData = authData orelse return error.MissingField,
        .attStmt = attStmt orelse return error.MissingField,
        .epAtt = epAtt,
        .largeBlobKey = largeBlobKey,
    };
}

test "attestationObject encoding - no attestation" {
    const allocator = std.testing.allocator;
    //var authData = std.ArrayList(u8).init(allocator);
    //defer authData.deinit();
    var attObj = std.Io.Writer.Allocating.init(allocator);
    defer attObj.deinit();

    const k = try cbor.cose.Key.fromP256Pub(.Es256, try EcdsaP256Sha256.PublicKey.fromSec1("\x04\xd9\xf4\xc2\xa3\x52\x13\x6f\x19\xc9\xa9\x5d\xa8\x82\x4a\xb5\xcd\xc4\xd5\x63\x1e\xbc\xfd\x5b\xdb\xb0\xbf\xff\x25\x36\x09\x12\x9e\xef\x40\x4b\x88\x07\x65\x57\x60\x07\x88\x8a\x3e\xd6\xab\xff\xb4\x25\x7b\x71\x23\x55\x33\x25\xd4\x50\x61\x3c\xb5\xbc\x9a\x3a\x52"), allocator);
    defer k.deinit(allocator);
    var serialized_cred = std.Io.Writer.Allocating.init(allocator);
    defer serialized_cred.deinit();
    try cbor.DataItem.encode(&serialized_cred.writer, &k, .{});

    const acd = try fido.common.AttestedCredentialData.new(
        .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        &.{ 0xb3, 0xf8, 0xcd, 0xb1, 0x80, 0x20, 0x91, 0x76, 0xfa, 0x20, 0x1a, 0x51, 0x6d, 0x1b, 0x42, 0xf8, 0x02, 0xa8, 0x0d, 0xaf, 0x48, 0xd0, 0x37, 0x88, 0x21, 0xa6, 0xfb, 0xdd, 0x52, 0xde, 0x16, 0xb7, 0xef, 0xf6, 0x22, 0x25, 0x72, 0x43, 0x8d, 0xe5, 0x85, 0x7e, 0x70, 0xf9, 0xef, 0x05, 0x80, 0xe9, 0x37, 0xe3, 0x00, 0xae, 0xd0, 0xdf, 0xf1, 0x3f, 0xb6, 0xa3, 0x3e, 0xc3, 0x8b, 0x81, 0xca, 0xd0 },
        serialized_cred.written(),
        allocator,
    );
    defer acd.deinit(allocator);

    const ad = AuthenticatorData{
        .rpIdHash = .{ 0x21, 0x09, 0x18, 0x5f, 0x69, 0x3a, 0x01, 0xea, 0x1a, 0x26, 0x41, 0xf8, 0x2d, 0x52, 0xfb, 0xae, 0xee, 0x0a, 0x4f, 0x47, 0xe3, 0x37, 0x4d, 0xfe, 0xf8, 0x70, 0x83, 0x8d, 0xe4, 0x9b, 0x0e, 0x97 },
        .flags = .{
            .up = 1,
            .rfu1 = 0,
            .uv = 0,
            .be = 0,
            .bs = 0,
            .rfu2 = 0,
            .at = 1,
            .ed = 0,
        },
        .signCount = 0,
        .attestedCredentialData = acd,
    };

    //try ad.encode(authData.writer());

    const ao = @This(){
        .fmt = .@"packed",
        .authData = ad,
        .attStmt = AttestationStatement{ .none = .{} },
    };

    try cbor.DataItem.encode(&attObj.writer, ao, .{ .allocator = allocator });

    // {1: "packed", 2: h'2109185f693a01ea1a2641f82d52fbaeee0a4f47e3374dfef870838de49b0e974100000000000000000000000000000000000000000040b3f8cdb180209176fa201a516d1b42f802a80daf48d0378821a6fbdd52de16b7eff6222572438de5857e70f9ef0580e937e300aed0dff13fb6a33ec38b81cad0a5010203262001215820d9f4c2a352136f19c9a95da8824ab5cdc4d5631ebcfd5bdbb0bfff253609129e225820ef404b880765576007888a3ed6abffb4257b7123553325d450613cb5bc9a3a52', 3: {}}
    try std.testing.expectEqualSlices(u8, "\xa3\x01\x66\x70\x61\x63\x6b\x65\x64\x02\x58\xc4\x21\x09\x18\x5f\x69\x3a\x01\xea\x1a\x26\x41\xf8\x2d\x52\xfb\xae\xee\x0a\x4f\x47\xe3\x37\x4d\xfe\xf8\x70\x83\x8d\xe4\x9b\x0e\x97\x41\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x40\xb3\xf8\xcd\xb1\x80\x20\x91\x76\xfa\x20\x1a\x51\x6d\x1b\x42\xf8\x02\xa8\x0d\xaf\x48\xd0\x37\x88\x21\xa6\xfb\xdd\x52\xde\x16\xb7\xef\xf6\x22\x25\x72\x43\x8d\xe5\x85\x7e\x70\xf9\xef\x05\x80\xe9\x37\xe3\x00\xae\xd0\xdf\xf1\x3f\xb6\xa3\x3e\xc3\x8b\x81\xca\xd0\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20\xd9\xf4\xc2\xa3\x52\x13\x6f\x19\xc9\xa9\x5d\xa8\x82\x4a\xb5\xcd\xc4\xd5\x63\x1e\xbc\xfd\x5b\xdb\xb0\xbf\xff\x25\x36\x09\x12\x9e\x22\x58\x20\xef\x40\x4b\x88\x07\x65\x57\x60\x07\x88\x8a\x3e\xd6\xab\xff\xb4\x25\x7b\x71\x23\x55\x33\x25\xd4\x50\x61\x3c\xb5\xbc\x9a\x3a\x52\x03\xa0", attObj.written());
}

test "encode makeCredential with hmac-secret response" {
    const allocator = std.testing.allocator;

    const res = "\xa3\x01\x66\x70\x61\x63\x6b\x65\x64\x02\x59\x01\x04\x5f\x4f\x69\x5e\x8e\x74\xed\x01\x9b\xfe\xf6\x3a\x30\x7f\xbe\x99\x17\xd8\x27\x22\xdf\x81\x80\x7e\x1b\x0d\xc0\x66\x1e\x3d\xee\xa7\xcd\x00\x00\x00\x00\x73\x79\x63\x2e\x70\x61\x73\x73\x6b\x65\x65\x7a\x2e\x6f\x72\x67\x00\x24\x30\x31\x61\x31\x34\x66\x33\x32\x2d\x64\x35\x37\x30\x2d\x37\x36\x65\x64\x2d\x61\x31\x64\x37\x2d\x39\x32\x65\x31\x61\x64\x33\x31\x35\x66\x61\x65\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20\xe8\x42\xc0\x1d\x8e\x21\x38\x0b\x81\x16\xb2\x4f\xf2\x1f\x5f\x65\xc7\x44\x76\x19\x28\x64\x3b\x4d\x58\xb6\xc9\x58\xcd\x6f\xdf\xbd\x22\x58\x20\x54\xf5\xed\x6d\x51\x28\x8f\xdb\x9d\x4b\xd3\x36\x0c\x02\xfc\x49\x02\x68\x48\x94\x21\xb6\x95\x95\x75\x7e\x82\x12\x40\x01\xf6\xae\xa3\x6b\x63\x72\x65\x64\x50\x72\x6f\x74\x65\x63\x74\x02\x6b\x68\x6d\x61\x63\x2d\x73\x65\x63\x72\x65\x74\xf5\x6e\x68\x6d\x61\x63\x2d\x73\x65\x63\x72\x65\x74\x2d\x6d\x63\x58\x30\xa4\xab\x57\xb1\x62\xdf\x58\x16\x7e\xc4\xa4\x7d\xdf\xbb\x26\x0b\x62\x24\x9b\x6c\xbd\x92\x5e\xd4\x2e\x51\xc2\xca\xa8\x5d\xc7\x83\x92\xe4\xbd\x37\xde\x54\x20\x39\x09\xb5\xd7\x10\xcb\x4a\x91\xbe\x03\xa2\x63\x61\x6c\x67\x26\x63\x73\x69\x67\x58\x48\x30\x46\x02\x21\x00\xa8\x9e\xb3\x2b\xd8\x1c\x75\x98\x72\x0b\xb1\x22\x5f\x8f\x28\x6a\x74\x33\xc8\x46\x5d\xd5\xa7\xf9\xf2\x45\x48\x49\x70\x2b\xa0\xce\x02\x21\x00\xe8\x2d\x61\x29\x6e\x13\x7f\x06\xde\x43\xbd\x38\x1c\x97\x5d\xa6\xd5\x5a\xe5\x27\x5b\xa4\xd1\xe4\x8d\x8e\xbd\xf0\x4a\xd7\xbd\x06";

    const response = @This(){
        .fmt = .@"packed",
        .authData = .{
            .rpIdHash = "\x5f\x4f\x69\x5e\x8e\x74\xed\x01\x9b\xfe\xf6\x3a\x30\x7f\xbe\x99\x17\xd8\x27\x22\xdf\x81\x80\x7e\x1b\x0d\xc0\x66\x1e\x3d\xee\xa7".*,
            .flags = @fromBackingInt(0xcd),
            .signCount = 0,
            .attestedCredentialData = .{
                .aaguid = "\x73\x79\x63\x2e\x70\x61\x73\x73\x6b\x65\x65\x7a\x2e\x6f\x72\x67".*,
                .credential_length = 0x24,
                .credential_id = "\x30\x31\x61\x31\x34\x66\x33\x32\x2d\x64\x35\x37\x30\x2d\x37\x36\x65\x64\x2d\x61\x31\x64\x37\x2d\x39\x32\x65\x31\x61\x64\x33\x31\x35\x66\x61\x65",
                .credential_public_key = "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20\xe8\x42\xc0\x1d\x8e\x21\x38\x0b\x81\x16\xb2\x4f\xf2\x1f\x5f\x65\xc7\x44\x76\x19\x28\x64\x3b\x4d\x58\xb6\xc9\x58\xcd\x6f\xdf\xbd\x22\x58\x20\x54\xf5\xed\x6d\x51\x28\x8f\xdb\x9d\x4b\xd3\x36\x0c\x02\xfc\x49\x02\x68\x48\x94\x21\xb6\x95\x95\x75\x7e\x82\x12\x40\x01\xf6\xae",
            },
            .extensions = .{
                .credProtect = .userVerificationOptionalWithCredentialIDList,
                .@"hmac-secret" = .{ .create = true },
                .@"hmac-secret-mc" = .{
                    .output = .{
                        .one_salt = "\xa4\xab\x57\xb1\x62\xdf\x58\x16\x7e\xc4\xa4\x7d\xdf\xbb\x26\x0b\x62\x24\x9b\x6c\xbd\x92\x5e\xd4\x2e\x51\xc2\xca\xa8\x5d\xc7\x83\x92\xe4\xbd\x37\xde\x54\x20\x39\x09\xb5\xd7\x10\xcb\x4a\x91\xbe".*,
                    },
                },
            },
        },
        .attStmt = .{
            .@"packed" = .{
                .alg = .Es256,
                .sig = "\x30\x46\x02\x21\x00\xa8\x9e\xb3\x2b\xd8\x1c\x75\x98\x72\x0b\xb1\x22\x5f\x8f\x28\x6a\x74\x33\xc8\x46\x5d\xd5\xa7\xf9\xf2\x45\x48\x49\x70\x2b\xa0\xce\x02\x21\x00\xe8\x2d\x61\x29\x6e\x13\x7f\x06\xde\x43\xbd\x38\x1c\x97\x5d\xa6\xd5\x5a\xe5\x27\x5b\xa4\xd1\xe4\x8d\x8e\xbd\xf0\x4a\xd7\xbd\x06",
            },
        },
    };

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();

    try cbor.DataItem.encode(&out.writer, response, .{
        .allocator = allocator,
    });

    try std.testing.expectEqualSlices(u8, res, out.written());
}
