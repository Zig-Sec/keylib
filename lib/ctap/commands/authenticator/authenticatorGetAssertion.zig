const std = @import("std");
const cbor = @import("zbor");
const cks = @import("cks");
const fido = @import("../../../main.zig");
const helper = @import("helper.zig");

pub fn authenticatorGetAssertion(
    auth: *fido.ctap.authenticator.Auth,
    request: []const u8,
    out: *std.Io.Writer,
) fido.ctap.StatusCodes {
    var status: fido.ctap.StatusCodes = .ctap1_err_success;

    authenticatorGetAssertion_(
        auth,
        request,
        out,
        &status,
    ) catch |e| {
        if (status == .ctap1_err_success) {
            status = .ctap1_err_other;
        }

        std.log.err("authenticatorGetAssertion request failed with error: {any}", .{e});
    };

    return status;
}

pub fn authenticatorGetAssertion_(
    auth: *fido.ctap.authenticator.Auth,
    request: []const u8,
    out: *std.Io.Writer,
    status: *fido.ctap.StatusCodes,
) !void {
    var arena = std.heap.ArenaAllocator.init(auth.allocator);
    defer _ = arena.reset(.free_all);
    const allocator = arena.allocator();

    var reader = std.Io.Reader.fixed(request);
    const di = cbor.DataItem.new(&reader) catch |e| {
        status.* = .ctap2_err_invalid_cbor;
        return e;
    };
    const gap = di.decode(
        fido.ctap.request.GetAssertion,
        .{
            .allocator = allocator,
        },
    ) catch |e| {
        std.log.err("unable to map request to `GetAssertion` data type", .{});
        status.* = .ctap2_err_invalid_cbor;
        return e;
    };
    //defer gap.deinit(auth.allocator);

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 1. and 2. Verify pinUvAuthParam
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    status.* = helper.verifyPinUvAuthParam(auth, gap);
    if (status.* != .ctap1_err_success) return error.PinUvAuthVerification;

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 3. we'll create the response struct later on!
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    var uv_response = false;
    var up_response = false;

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 4. Validate options
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const uv_supported = auth.uvSupported();

    var uv = gap.requestsUv();
    uv = if (gap.pinUvAuthParam != null) false else uv; // pin overwrites uv
    if (uv and !uv_supported) {
        status.* = fido.ctap.StatusCodes.ctap2_err_invalid_option;
        return error.InvalidOption;
    }

    const rk = gap.requestsRk();
    if (rk) {
        status.* = fido.ctap.StatusCodes.ctap2_err_unsupported_option;
        return error.UnsupportedOption;
    }

    const up = gap.requestsUp();

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 5. Validate alwaysUv
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const alwaysUv = auth.alwaysUv() catch |e| {
        std.log.err("failed to obtain alwaysUv setting ({any})", .{e});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return e;
    };
    const noMcGaPermissionsWithClientPin = auth.noMcGaPermissionsWithClientPin();

    if (alwaysUv and up) blk: {
        const is_protected = auth.isProtected();

        if (!is_protected) {
            std.log.err("getAssertion: alwaysUv = true but not protected", .{});
            // This handles the case that clientPin is supported in general
            // but not configured yet.
            if (auth.clientPinSupported()) |_| {
                if (!noMcGaPermissionsWithClientPin) {
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_required;
                    return error.PinRequired;
                }
            } else {
                status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
                return error.OperationDenied;
            }
        }

        if (gap.pinUvAuthParam != null) {
            // Go to step 6
            break :blk;
        }

        if (uv) {
            // Go to step 6
            break :blk;
        }

        if (!uv and uv_supported) {
            uv = true;
            break :blk;
        }

        if (auth.clientPinSupported() != null and !noMcGaPermissionsWithClientPin) {
            status.* = fido.ctap.StatusCodes.ctap2_err_pin_required;
            return error.PinRequired;
        }

        // Else: clientPin is not supported
        status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
        return error.OperationDenied;
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 6. Validate enterpriseAttestation
    //
    // WE ARE CURRENTLY NOT ENTERPRISE ATTESTATION CAPABLE!
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (gap.enterpriseAttestation) |ea| {
        std.log.err("getAssertion: enterprise attestation not supported", .{});
        _ = ea;
        status.* = fido.ctap.StatusCodes.ctap1_err_invalid_parameter;
        return error.InvalidParameter;
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 6. Verify user
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (auth.isProtected()) {
        if (gap.pinUvAuthParam) |puap| {
            const puap_slice = try puap.get(allocator);
            //defer auth.allocator.free(puap_slice);

            if (!auth.token.verify_token(
                &gap.clientDataHash,
                puap_slice,
            )) {
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            }

            if (auth.token.permissions & 0x02 == 0) {
                // Check if ga permission is set
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            }

            if (auth.token.rp_id) |rp_id| {
                // Match rpIds if possible
                if (!std.mem.eql(u8, gap.rpId, rp_id)) {
                    // Ids don't match
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                    return error.PinAuthInvalid;
                }
            }

            if (!auth.token.getUserVerifiedFlagValue()) {
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            } else {
                uv_response = true;
            }

            // associate the rpId with the token
            if (auth.token.rp_id == null) {
                auth.token.setRpId(gap.rpId) catch |e| {
                    status.* = fido.ctap.StatusCodes.ctap1_err_other;
                    return e;
                };
            }
        } else if (uv) {
            const uvState = auth.token.performBuiltInUv(
                true,
                auth,
                "Get Assertion",
                null,
                .{ .id = gap.rpId },
            );
            switch (uvState) {
                .Blocked => {
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_blocked;
                    return error.PinBlocked;
                },
                .Timeout => {
                    status.* = fido.ctap.StatusCodes.ctap2_err_user_action_timeout;
                    return error.UserActionTimeout;
                },
                .Denied => {
                    if (auth.clientPinSupported()) |supported| {
                        if (supported and !noMcGaPermissionsWithClientPin) {
                            status.* = fido.ctap.StatusCodes.ctap2_err_pin_required;
                            return error.PinRequired;
                        }
                    }
                    status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
                    return error.OperationDenied;
                },
                .Accepted => {
                    uv_response = true;
                },
                .AcceptedWithUp => {
                    uv_response = true;
                    up_response = true;
                },
            }
        }
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 8. Locate credentials
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    var selected_credential: ?fido.ctap.authenticator.Credential = null;
    defer if (selected_credential) |*c| c.deinit(auth.allocator);
    var total_credentials: usize = 0;
    var credential = auth.callbacks.read_first(
        null,
        gap.rpId,
        null,
        auth.allocator,
        auth.io,
    ) catch |e| {
        std.log.err("failed to read credential", .{});
        status.* = fido.ctap.StatusCodes.ctap2_err_no_credentials;
        return e;
    };

    while (true) {
        var skip = false;
        const policy = credential.policy;

        // if credential protection for a credential is marked as
        // userVerificationRequired, and the "uv" bit is false in
        // the response, remove that credential from the applicable
        // credentials list
        if (policy == .userVerificationRequired and !uv_response) {
            skip = true;
        }

        // if credential protection for a credential is marked as
        // userVerificationOptionalWithCredentialIDList and there
        // is no allowList passed by the client and the "uv" bit is
        // false in the response, remove that credential from the
        // applicable credentials list
        if (policy == .userVerificationOptionalWithCredentialIDList and gap.allowList == null and !uv_response) {
            skip = true;
        }

        // TODO: check allow list

        if (!skip) {
            total_credentials += 1;
            if (selected_credential == null) {
                selected_credential = credential;
            } else {
                credential.deinit(auth.allocator);
            }
        } else {
            credential.deinit(auth.allocator);
        }

        credential = auth.callbacks.read_next(
            auth.allocator,
            auth.io,
        ) catch {
            break;
        };
    }

    // We previously iterated over all credentials, now we have to get back to the
    // first one, so we can iterate over the remaining ones using getNextAssertion.
    credential = auth.callbacks.read_first(
        null,
        gap.rpId,
        null,
        auth.allocator,
        auth.io,
    ) catch |e| {
        status.* = fido.ctap.StatusCodes.ctap2_err_no_credentials;
        return e;
    };
    credential.deinit(auth.allocator); // we discard it right away

    if (selected_credential == null) {
        status.* = fido.ctap.StatusCodes.ctap2_err_no_credentials;
        return error.NoCredentials;
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 10. Check user presence
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (up and !up_response) {
        if (gap.pinUvAuthParam != null) {
            if (!auth.token.getUserPresentFlagValue()) {
                if (auth.callbacks.up(
                    "Authentication: Verification Failed",
                    null,
                    .{ .id = gap.rpId },
                    auth.allocator,
                    auth.io,
                ) != .Accepted) {
                    status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
                    return error.OperationDenied;
                }
            }
        } else {
            if (!up_response) {
                if (auth.callbacks.up(
                    "Authentication: Verification Failed",
                    null,
                    .{ .id = gap.rpId },
                    auth.allocator,
                    auth.io,
                ) != .Accepted) {
                    status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
                    return error.OperationDenied;
                }
            }
        }

        up_response = true;

        auth.token.clearUserPresentFlag();
        auth.token.clearUserVerifiedFlag();
        auth.token.clearPinUvAuthTokenPermissionsExceptLbw();
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 10. Process extensions
    // ++++++++++++++++++++++++++++++++++++++++++++++++

    var @"hmac-secret": ?fido.ctap.extensions.Secret = null;
    if (gap.extensions) |extensions| {
        if (extensions.@"hmac-secret") |hms| {
            switch (hms) {
                .get => |hmsget| {
                    var stat: fido.ctap.StatusCodes = .ctap1_err_success;

                    // We don't support pinUv version 1 with this impl, this
                    // means the client MUST provide the pinUvAuthProtocol
                    // version with the extension request.
                    if (hmsget.pinUvAuthProtocol == null or hmsget.pinUvAuthProtocol.? != .V2) {
                        status.* = .ctap2_err_pin_auth_invalid;
                        return error.PinAuthInvalid;
                    }

                    // If "up" is set to false, authenticator returns
                    // CTAP2_ERR_UNSUPPORTED_OPTION
                    if (!up) {
                        status.* = .ctap2_err_unsupported_option;
                        return error.UnsupportedOption;
                    }

                    @"hmac-secret" = hmsget.generate(
                        &stat,
                        auth,
                        &selected_credential.?,
                        uv_response, // uv is checked internally
                    );

                    if (stat != .ctap1_err_success) {
                        status.* = stat;
                        return error.Other;
                    }
                },
                else => {},
            }
        }
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 11. + 12. Finally select credential
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // Fuck sorting the credentials ...
    // ... credential has already been selected

    var write_back: bool = false;
    if (!auth.constSignCount) {
        selected_credential.?.sign_count += 1;
        write_back = true;
    }
    const usageCnt = selected_credential.?.sign_count;

    const user = if (uv_response) blk: {
        // User identifiable information (name, DisplayName, icon)
        // inside the publicKeyCredentialUserEntity MUST NOT be returned
        // if user verification is not done by the authenticator
        break :blk selected_credential.?.user;
    } else blk: {
        break :blk fido.common.User{ .id = selected_credential.?.user.id };
    };

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 13. Sign data
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    var auth_data = fido.common.AuthenticatorData{
        .rpIdHash = undefined,
        .flags = .{
            .up = if (up_response) 1 else 0,
            .rfu1 = 0,
            .uv = if (uv_response) 1 else 0,
            .be = if (selected_credential.?.be) 1 else 0,
            .bs = if (selected_credential.?.bs) 1 else 0,
            .rfu2 = 0,
            .at = 0,
            .ed = 0,
        },
        .signCount = @intCast(usageCnt),
    };

    if (@"hmac-secret") |hms| {
        auth_data.extensions = .{
            .@"hmac-secret" = .{ .output = hms },
        };
        auth_data.flags.ed = 1;
    }

    std.crypto.hash.sha2.Sha256.hash( // calculate rpId hash
        gap.rpId,
        &auth_data.rpIdHash,
        .{},
    );

    var ad = std.Io.Writer.Allocating.init(allocator);
    //defer ad.deinit();

    auth_data.encode(&ad.writer) catch |e| {
        std.log.err("getAssertion: authData encode error ({any})", .{e});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return e;
    };

    // --------------------        ----------------
    // | authenticatorData |      | clientDataHash |
    // --------------------        ----------------
    //         |                          |
    //         ------------------------- | |
    //                                    |
    //         PRIVATE KEY -----------> SIGN
    //                                    |
    //                                    v
    //                           ASSERTION SIGNATURE
    var sig_buffer: [256]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&sig_buffer);
    const fba_allocator = fba.allocator();

    const sig = selected_credential.?.key.sign(
        &.{ ad.written(), &gap.clientDataHash },
        fba_allocator,
        .{
            .sig_format = .fido,
        },
    ) catch |e| {
        std.log.err(
            "getAssertion: signature creation failed for credential with id: {x}",
            .{selected_credential.?.id},
        );
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return e;
    };

    const gar = fido.ctap.response.GetAssertion{
        .credential = fido.common.PublicKeyCredentialDescriptor.new(
            selected_credential.?.id,
            .@"public-key",
            null,
            allocator,
        ) catch |e| {
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return e;
        },
        .authData = ad.written(),
        .signature = sig,
        .user = user,
        .numberOfCredentials = total_credentials,
    };
    //defer gar.deinit(auth.allocator);

    if (total_credentials > 1) {
        if (auth.getAssertion) |auga| {
            auga.deinit(auth.allocator);
            auth.getAssertion = null;
        }

        const rp_id_copy = auth.allocator.dupe(u8, gap.rpId) catch |e| {
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return e;
        };
        errdefer auth.allocator.free(rp_id_copy);

        var allow_list_copy: ?std.ArrayListUnmanaged(fido.common.PublicKeyCredentialDescriptor) = null;
        errdefer {
            if (allow_list_copy) |*alc| {
                for (alc.items) |elem| elem.deinit(auth.allocator);
                alc.deinit(auth.allocator);
            }
        }

        if (gap.allowList) |list| {
            allow_list_copy = .empty;

            for (list) |elem| {
                const elem_copy = elem.copy(auth.allocator) catch |e| {
                    status.* = fido.ctap.StatusCodes.ctap1_err_other;
                    return e;
                };
                allow_list_copy.?.append(auth.allocator, elem_copy) catch |e| {
                    elem_copy.deinit(auth.allocator);
                    status.* = fido.ctap.StatusCodes.ctap1_err_other;
                    return e;
                };
            }
        }

        // toOwnedSlice is the last fallible step; afterwards ownership of all
        // copies moves into auth.getAssertion.
        const allow_list_slice: ?[]const fido.common.PublicKeyCredentialDescriptor =
            if (allow_list_copy) |*alc| alc.toOwnedSlice(auth.allocator) catch |e| {
                status.* = fido.ctap.StatusCodes.ctap1_err_other;
                return e;
            } else null;

        // This is important for authenticatorGetNextAssertion
        auth.getAssertion = .{
            .ts = std.Io.Timestamp.now(auth.io, .real),
            .total = total_credentials,
            .count = 1,
            .up = up_response,
            .uv = uv_response,
            .allowList = allow_list_slice,
            .rpId = rp_id_copy,
            .cdh = gap.clientDataHash,
        };
    }
    errdefer {
        if (auth.getAssertion) |aga| {
            aga.deinit(auth.allocator);
        }
        auth.getAssertion = null;
    }

    if (write_back) {
        // If the sign count is not updated we don't need to update the
        // credentials DB entry, i.e. shared resident keys (passkeys)
        // are not at risk getting out of sync.
        auth.callbacks.write(
            selected_credential.?,
            auth.allocator,
            auth.io,
        ) catch |e| {
            std.log.err("getAssertion: unable to update credential", .{});
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return e;
        };
    }

    cbor.DataItem.encode(out, gar, .{}) catch |e| {
        std.log.err("getAssertion: cbor encoding error", .{});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return e;
    };
}
