//! Representation of a FIDO2 authenticator

const std = @import("std");
const cbor = @import("zbor");
const fido = @import("../../main.zig");

const Allocator = std.mem.Allocator;

const Callbacks = fido.ctap.authenticator.callbacks.Callbacks;
const Ctap2CommandMapping = fido.ctap.authenticator.callbacks.Ctap2CommandMapping;
const Data = fido.ctap.authenticator.callbacks.Data;
const DataIterator = fido.ctap.authenticator.callbacks.DataIterator;
const Error = fido.ctap.authenticator.callbacks.Error;
const Settings = fido.ctap.authenticator.Settings;
const PinUvAuth = fido.ctap.pinuv.PinUvAuth;
const AttestationType = fido.common.AttestationType;
const PublicKeyCredentialParameters = fido.common.PublicKeyCredentialParameters;
const PublicKeyCredentialDescriptor = fido.common.PublicKeyCredentialDescriptor;

const Response = fido.ctap.authenticator.Response;
const StatusCodes = fido.ctap.StatusCodes;
const Commands = fido.ctap.commands.Commands;
const dt = fido.common.dt;
const ClientDataHash = fido.ctap.crypto.ClientDataHash;

/// Authenticator
///
/// ## pinUvAuth
///
/// When using some form of user verification, the following settings are valid:
///
/// - built in user verification (`uv = true`):
///   - When using builtin user verification, one must also provide the `uv` callback.
/// - pin authentication (`clientPin != null`):
///   - When using client pin authentication, one must also provide the `uv` and `set_pin` callbacks.
pub const Auth = struct {
    const Self = @This();

    /// Callbacks provided by the underlying platform
    callbacks: Callbacks,

    /// Offer users the option to "override" certain functions related
    /// to CTAP2 commands. This has (at least) two advantages:
    /// 1. Users can use their own functions, e.g. they only need a specific
    ///    want to experiment, want a updated version of a callback.
    /// 2. We dont need to provide the full spec but only the basics.
    ///    Users can then add what they need.
    commands: []const Ctap2CommandMapping = &.{
        .{ .cmd = 0x01, .cb = fido.ctap.commands.authenticator.authenticatorMakeCredential },
        .{ .cmd = 0x02, .cb = fido.ctap.commands.authenticator.authenticatorGetAssertion },
        .{ .cmd = 0x04, .cb = fido.ctap.commands.authenticator.authenticatorGetInfo },
        .{ .cmd = 0x06, .cb = fido.ctap.commands.authenticator.authenticatorClientPin },
        .{ .cmd = 0x08, .cb = fido.ctap.commands.authenticator.authenticatorGetNextAssertion },
        .{ .cmd = 0x0b, .cb = fido.ctap.commands.authenticator.authenticatorSelection },
    },

    /// Authenticator settings that represent the authenticators capabilities
    settings: Settings,

    /// Pin uv auth protocol
    token: PinUvAuth,

    attestation: AttestationType = .Self,

    /// Determines if the authenticator should use a constant signature counter.
    ///
    /// A Relying Party stores the signature counter of the most recent authenticatorGetAssertion operation.
    /// In subsequent authenticatorGetAssertion operations, the Relying Party compares the stored signature
    /// counter value with the new signCount value returned in the assertion’s authenticator data.
    ///
    /// * `false` - The signature counter is never incremented (stays always 0). This can be used for shared
    /// resident keys (passkeys) where "clone detection" is not required.
    /// * `true` - Increment the signature counter for each successful signature creation.
    constSignCount: bool = false,

    getAssertion: ?struct {
        ts: std.Io.Timestamp,
        count: usize,
        total: usize,
        up: bool,
        uv: bool,
        allowList: ?[]const PublicKeyCredentialDescriptor = null,
        rpId: []const u8,
        cdh: ClientDataHash,

        pub fn deinit(self: *const @This(), allocator: std.mem.Allocator) void {
            allocator.free(self.rpId);
            if (self.allowList) |al| {
                for (al) |elem| elem.deinit(allocator);
                allocator.free(al);
            }
        }
    } = null,

    /// Define if credentials created during makeCredential may be backed up (BE = 1).
    /// This will set the `be` field of all new credentials to `true`.
    ///
    /// Credential backup eligibility and current backup state is conveyed by the BE
    /// and BS flags in the authenticator data, as defined in the table below.
    ///
    /// The value of the BE flag is set during authenticatorMakeCredential operation
    /// and MUST NOT change.
    ///
    /// The value of the BS flag may change over time based on the current state of
    /// the public key credential source. Table  below defines valid combinations and
    /// their meaning.
    ///
    ///  BE | BS |
    /// -----------------------------------
    ///  0  | 0  | The credential is a single-device credential.
    ///  0  | 1  | This combination is not allowed.
    ///  1  | 0  | The credential is a multi-device credential and is not currently backed up.
    ///  1  | 1  | The credential is a multi-device credential and is currently backed up.
    ///
    general_backup_eligibility: bool = false,

    /// Io interface for:
    /// - CSPRNG
    /// - Timestamp
    io: std.Io,

    allocator: std.mem.Allocator,

    pub fn default(
        callbacks: Callbacks,
        allocator: std.mem.Allocator,
        io: std.Io,
    ) @This() {
        return .{
            .callbacks = callbacks,
            .settings = .{
                .versions = &.{ .FIDO_2_0, .FIDO_2_1 },
                .extensions = &.{.credProtect},
                .aaguid = "\x6f\x15\x82\x74\xaa\xb6\x44\x3d\x9b\xcf\x8a\x3f\x69\x29\x7c\x88".*,
                .options = .{
                    .credMgmt = false,
                    .rk = true,
                    .uv = if (callbacks.uv) |_| true else null,
                    // This is a platform authenticator even if we use usb for ipc
                    .plat = true,
                    // We don't support client pin
                    .clientPin = null,
                    .pinUvAuthToken = true,
                    .alwaysUv = false,
                },
                .pinUvAuthProtocols = &.{.V2},
                .transports = &.{.usb},
                .algorithms = &.{.{ .alg = .Es256 }},
                .firmwareVersion = 0xcafe,
                .remainingDiscoverableCredentials = 100,
            },
            .token = PinUvAuth.v2(std.crypto.random),
            .algorithms = &.{
                fido.ctap.crypto.algorithms.Es256,
            },
            .io = io,
            .allocator = allocator,
        };
    }

    pub fn init(self: *@This()) !void {
        // Initialize piNUv
        self.token.initialize();
    }

    pub fn handle(
        self: *@This(),
        out: *[fido.ctap.transports.ctaphid.authenticator.MAX_DATA_SIZE]u8,
        request: []const u8,
    ) []const u8 {
        // Encode the response directly into `out`. An allocating writer would
        // over-allocate while growing and fail well before `out` is full.
        var res = std.Io.Writer.fixed(out);
        const response = &res;

        response.writeByte(0x00) catch {
            std.log.err("Auth.handle: unable to initialize response", .{});
            out[0] = @backingInt(StatusCodes.ctap1_err_other);
            return out[0..1];
        };

        // Decode the command of the given message
        if (request.len < 1) {
            out[0] = @backingInt(StatusCodes.ctap1_err_invalid_length);
            return out[0..1];
        }
        const cmd = request[0];

        // Updates (and possibly invalidates) an existing pinUvAuth token. This has to
        // be done before handling any request.
        self.token.pinUvAuthTokenUsageTimerObserver(
            std.Io.Timestamp.now(self.io, .real),
            self.allocator,
        );

        if (request.len > 1) {
            std.log.debug("request({d}): {x}", .{ cmd, request[1..] });
        }

        std.log.debug("command: {any}", .{cmd});

        for (self.commands) |command| {
            if (command.cmd == cmd) {
                const status = command.cb(
                    self,
                    request[1..],
                    response,
                );

                out[0] = @backingInt(status);
                if (status != .ctap1_err_success) {
                    return out[0..1];
                }

                break;
            }
        } else {
            std.log.err("invalid command: {d}", .{cmd});
            out[0] = @backingInt(StatusCodes.ctap2_err_not_allowed);
            return out[0..1];
        }

        std.log.debug("response({d}): {x}", .{ cmd, res.buffered() });
        return res.buffered();
    }

    /// Given a set of credential parameters, select the first algorithm that is also supported by the authenticator.
    pub fn selectSignatureAlgorithm(self: *@This(), params: []const PublicKeyCredentialParameters) ?cbor.cose.Algorithm {
        for (self.settings.algorithms) |alg| {
            for (params) |param| {
                if (param.alg == alg.alg) {
                    return alg.alg;
                }
            }
        }
        return null;
    }

    /// Returns true if the authenticator supports (built in) user verification
    pub fn uvSupported(self: *@This()) bool {
        return self.settings.options.uv != null and
            self.settings.options.uv.? and
            self.callbacks.uv != null;
    }

    pub fn clientPinSupported(self: *@This()) ?bool {
        return self.settings.options.clientPin != null and
            self.settings.options.clientPin.? and
            self.callbacks.uv != null and
            self.callbacks.set_pin != null;
    }

    /// Returns true if the authenticator is protected by some form of user verification
    pub fn isProtected(self: *@This()) bool {
        return self.uvSupported() or if (self.clientPinSupported()) |cp| cp else false;
    }

    /// Returns true if the authenticator supports resident keys/ discoverable credentials/ passkey
    pub fn rkSupported(self: *@This()) bool {
        return self.settings.options.rk;
    }

    /// Returns true if always uv is enables, false otherwise
    pub fn alwaysUv(self: *@This()) !bool {
        const settings = self.callbacks.read_settings(
            self.allocator,
            self.io,
        );
        return settings.always_uv;
    }

    /// Returns true if the authenticator doesn't require some form of user verification
    pub fn makeCredUvNotRqd(self: *@This()) bool {
        return self.settings.options.makeCredUvNotRqd;
    }

    pub fn noMcGaPermissionsWithClientPin(self: *@This()) bool {
        return self.settings.options.noMcGaPermissionsWithClientPin;
    }

    pub fn deinit(self: *@This()) void {
        self.token.deinit(self.allocator);

        if (self.getAssertion) |ga| {
            ga.deinit(self.allocator);
        }
    }
};

test "makeCredential response fits into the CTAPHID buffer" {
    // Regression test: the response used to be encoded using an allocating
    // writer backed by a fixed buffer. While growing, the writer requested more
    // memory than available, i.e. large responses (e.g. ML-DSA-65) failed with
    // error.WriteFailed even though they fit into a CTAPHID message.
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const S = struct {
        fn up(_: []const u8, _: ?fido.common.User, _: ?fido.common.RelyingParty, _: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.UpResult {
            return .Accepted;
        }

        fn uv(_: []const u8, _: ?fido.common.User, _: ?fido.common.RelyingParty, _: ?[]const u8, _: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.UvResult {
            return .Accepted;
        }

        fn readFirst(_: ?[]const u8, _: ?[]const u8, _: ?[32]u8, _: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.CallbackError!fido.ctap.authenticator.Credential {
            return error.DoesNotExist;
        }

        fn readNext(_: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.CallbackError!fido.ctap.authenticator.Credential {
            return error.DoesNotExist;
        }

        fn write(_: fido.ctap.authenticator.Credential, _: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.CallbackError!void {}

        fn delete(_: []const u8, _: Allocator, _: std.Io) fido.ctap.authenticator.callbacks.CallbackError!void {}

        fn readSettings(_: Allocator, _: std.Io) fido.ctap.authenticator.Meta {
            return .{};
        }

        fn writeSettings(_: fido.ctap.authenticator.Meta, _: Allocator, _: std.Io) void {}
    };

    const cases = [_]struct {
        alg: cbor.cose.Algorithm,
        // The CBOR encoded COSE algorithm identifier
        id: []const u8,
        // Raw public key + signature size, i.e. a lower bound for the response
        min_len: usize,
    }{
        .{ .alg = .Es256, .id = "\x26", .min_len = 64 + 64 },
        .{ .alg = .@"ML-DSA-44", .id = "\x38\x2f", .min_len = 1312 + 2420 },
        .{ .alg = .@"ML-DSA-65", .id = "\x38\x30", .min_len = 1952 + 3309 },
    };

    for (cases) |case| {
        errdefer std.debug.print("failed for algorithm {any}\n", .{case.alg});

        var auth = Auth{
            .callbacks = .{
                .up = S.up,
                .uv = S.uv,
                .read_first = S.readFirst,
                .read_next = S.readNext,
                .write = S.write,
                .delete = S.delete,
                .read_settings = S.readSettings,
                .write_settings = S.writeSettings,
            },
            .settings = .{
                .versions = &.{.FIDO_2_1},
                .extensions = &.{"credProtect"},
                .aaguid = @splat(0),
                .options = .{ .rk = true, .uv = true, .pinUvAuthToken = true },
                .pinUvAuthProtocols = &.{.V2},
                .transports = &.{.usb},
                .algorithms = &.{.{ .alg = case.alg }},
                .firmwareVersion = 1,
                .remainingDiscoverableCredentials = 100,
            },
            .token = PinUvAuth.v2(io, allocator),
            .io = io,
            .allocator = allocator,
        };
        defer auth.deinit();
        try auth.init();

        // {
        //   1: h'0000...', 2: {"id": "example.com"},
        //   3: {"id": h'01', "name": "bob", "displayName": "bob"},
        //   4: [{"alg": <id>, "type": "public-key"}], 7: {"uv": true}
        // }
        const zeros: [32]u8 = @splat(0);
        const request = try std.mem.concat(allocator, u8, &.{
            "\x01\xa5",
            "\x01\x58\x20",
            &zeros,
            "\x02\xa1\x62id\x6bexample.com",
            "\x03\xa3\x62id\x41\x01\x64name\x63bob\x6bdisplayName\x63bob",
            "\x04\x81\xa2\x63alg",
            case.id,
            "\x64type\x6apublic-key",
            "\x07\xa1\x62uv\xf5",
        });
        defer allocator.free(request);

        var out: [fido.ctap.transports.ctaphid.authenticator.MAX_DATA_SIZE]u8 = undefined;
        const response = auth.handle(&out, request);

        try std.testing.expectEqual(@backingInt(StatusCodes.ctap1_err_success), response[0]);
        try std.testing.expect(response.len > case.min_len);
    }
}
