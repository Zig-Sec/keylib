const std = @import("std");
const cbor = @import("zbor");
const cks = @import("cks");
const uuid = @import("uuid");
const fido = @import("../../../main.zig");
const helper = @import("helper.zig");
const dt = fido.common.dt;

const deriveMacKey = fido.ctap.crypto.master_secret.deriveMacKey;
const deriveEncKey = fido.ctap.crypto.master_secret.deriveEncKey;

pub fn authenticatorMakeCredential(
    auth: *fido.ctap.authenticator.Auth,
    request: []const u8,
    out: *std.Io.Writer,
) fido.ctap.StatusCodes {
    var status: fido.ctap.StatusCodes = .ctap1_err_success;

    authenticatorMakeCredential_(
        auth,
        request,
        out,
        &status,
    ) catch |e| {
        if (status == .ctap1_err_success) {
            status = .ctap1_err_other;
        }

        std.log.err("authenticatorMakeCredential request failed with error: {any}", .{e});
    };

    return status;
}

pub fn authenticatorMakeCredential_(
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
        std.log.err("authenticatorMakeCredential: invalid data item ({any})", .{e});
        status.* = .ctap2_err_invalid_cbor;
        return error.InvalidCbor;
    };
    const mcp = di.decode(fido.ctap.request.MakeCredential, .{
        .allocator = allocator,
    }) catch |e| {
        std.log.err("unable to map request to `MakeCredential` data type ({any})", .{e});
        status.* = .ctap2_err_invalid_cbor;
        return error.InvalidCbor;
    };
    //defer mcp.deinit(auth.allocator);

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 1. and 2. Verify pinUvAuthParam
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    status.* = helper.verifyPinUvAuthParam(auth, mcp);
    if (status.* != .ctap1_err_success) return error.Other;

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 3. Validate pubKeyCredParams
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const alg = if (auth.selectSignatureAlgorithm(mcp.pubKeyCredParams)) |alg| alg else {
        std.log.warn("no matching algorithms between client and authenticator", .{});
        status.* = fido.ctap.StatusCodes.ctap2_err_unsupported_algorithm;
        return error.UnsupportedAlgorithm;
    };
    std.log.debug("selected alg: {any}", .{alg});

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 4. we'll create the response struct later on!
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    var uv_response = false;
    var up_response = false;

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 5. Validate options
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const uv_supported = auth.uvSupported();
    const rk_supported = auth.rkSupported();

    var uv = mcp.requestsUv();
    uv = if (mcp.pinUvAuthParam != null) false else uv; // pin overwrites uv
    if (uv and !uv_supported) {
        // If the authenticator does not support a built-in user verification
        // method end the operation by returning CTAP2_ERR_INVALID_OPTION
        std.log.err("makeCredential: uv requested by client but not supported", .{});
        status.* = fido.ctap.StatusCodes.ctap2_err_invalid_option;
        return error.InvalidOption;
    }

    const rk = mcp.requestsRk();
    if (rk and !rk_supported) {
        // If the rk option ID is not present in authenticatorGetInfo response,
        // end the operation by returning CTAP2_ERR_UNSUPPORTED_OPTION.
        std.log.err("makeCredential: rk requested by client but not supported", .{});
        status.* = fido.ctap.StatusCodes.ctap2_err_invalid_option;
        return error.InvalidOption;
    }

    const up = mcp.requestsUp();
    if (!up) {
        std.log.err("makeCredential: up = false not allowed", .{});
        status.* = fido.ctap.StatusCodes.ctap2_err_invalid_option;
        return error.InvalidOption;
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 6. Validate alwaysUv
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const alwaysUv = auth.alwaysUv() catch {
        std.log.err("MakeCredential: validate always uv", .{});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };
    var makeCredUvNotRqd = auth.makeCredUvNotRqd();
    const noMcGaPermissionsWithClientPin = auth.noMcGaPermissionsWithClientPin();

    if (alwaysUv) {
        // alwaysUv overwrites makeCredUvNotRqd
        makeCredUvNotRqd = false;

        const is_protected = auth.isProtected();

        if (!is_protected) {
            std.log.err("makeCredential: alwaysUv = true but not protected", .{});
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

        if (mcp.pinUvAuthParam == null and auth.uvSupported()) {
            // If the pinUvAuthParam is not present, and the uv option ID is true,
            // let the "uv" option be treated as being present with the value true.
            uv = true;
        }

        if (mcp.pinUvAuthParam == null and !uv) {
            std.log.err("makeCredential: alwaysUv = true but not protected", .{});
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
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 7. and 8. Validate makeCredUvNotRqd
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (makeCredUvNotRqd) {
        // This step returns an error if the platform tries to create a discoverable
        // credential without performing some form of user verification.
        if (auth.isProtected() and !uv and mcp.pinUvAuthParam == null and rk) {
            std.log.err("makeCredential: uv required for resident key", .{});
            if (auth.clientPinSupported()) |supported| {
                if (supported and !noMcGaPermissionsWithClientPin) {
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_required;
                    return error.PinRequired;
                }
            }
            status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
            return error.OperationDenied;
        }
    } else {
        // This step returns an error if the platform tries to create a credential
        // without performing some form of user verification when the makeCredUvNotRqd
        // option ID in authenticatorGetInfo's response is present with the value
        // false or is absent.
        if (auth.isProtected() and !uv and mcp.pinUvAuthParam == null) {
            std.log.err("makeCredential: requires user verification but uv = false and pinUvAuthParam not present", .{});
            if (auth.clientPinSupported()) |supported| {
                if (supported and !noMcGaPermissionsWithClientPin) {
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_required;
                    return error.PinRequired;
                }
            }
            status.* = fido.ctap.StatusCodes.ctap2_err_operation_denied;
            return error.OperationDenied;
        }
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 9. Validate enterpriseAttestation
    //
    // WE ARE CURRENTLY NOT ENTERPRISE ATTESTATION CAPABLE!
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (mcp.enterpriseAttestation) |ea| {
        std.log.err("makeCredential: enterprise attestation not supported", .{});
        _ = ea;
        status.* = fido.ctap.StatusCodes.ctap1_err_invalid_parameter;
        return error.InvalidParameter;
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 10. Check if non-discoverable credential creation
    //     is allowed
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    const skip_auth = (!rk and !uv and makeCredUvNotRqd and mcp.pinUvAuthParam == null);

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 11. Verify user (skip if skip_auth == true)
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (!skip_auth) {
        if (mcp.pinUvAuthParam) |puap| {
            const puap_slice = puap.get(allocator) catch {
                status.* = .ctap1_err_other;
                return error.Other;
            };
            //defer auth.allocator.free(puap_slice);

            if (!auth.token.verify_token(
                &mcp.clientDataHash,
                puap_slice,
            )) {
                std.log.err("pinUvAuth token verification failed", .{});
                std.log.debug("pinUvAuthParam: {x}", .{puap_slice});
                std.log.debug("clientDataHash: {x}", .{&mcp.clientDataHash});
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            }

            if (auth.token.permissions & 0x02 == 0) {
                // Check if ga permission is set
                std.log.err("ga permission missing", .{});
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            }

            if (auth.token.rp_id) |rp_id| {
                // Match rpIds if possible
                if (!std.mem.eql(u8, mcp.rp.id, rp_id)) {
                    // Ids don't match
                    std.log.err("rpId mismatch", .{});
                    status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                    return error.PinAuthInvalid;
                }
            }

            if (!auth.token.getUserVerifiedFlagValue()) {
                std.log.err("user verified flag = false", .{});
                status.* = fido.ctap.StatusCodes.ctap2_err_pin_auth_invalid;
                return error.PinAuthInvalid;
            } else {
                uv_response = true;
            }

            // associate the rpId with the token
            if (auth.token.rp_id == null) {
                auth.token.setRpId(mcp.rp.id) catch {
                    // rpId is unexpectedly long
                    std.log.err("MakeCredential: unexpectedly long rpId", .{});
                    status.* = fido.ctap.StatusCodes.ctap1_err_other;
                    return error.Other;
                };
            }
        } else if (uv) {
            const uvState = auth.token.performBuiltInUv(
                true,
                auth,
                "Make Credential",
                mcp.user,
                mcp.rp,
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
        } else {
            // This should be unreachable but we'll return an error
            // just in case.
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return error.Other;
        }
    }

    // If this step was skiped, then the authenticator is NOT protected by some form of
    // user verification, and step 4 has already ensured that the "uv" (uv_response) bit is false

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 12. Check exclude list
    // ++++++++++++++++++++++++++++++++++++++++++++++++

    if (mcp.excludeList) |ecllist| {
        for (ecllist) |item| {
            var cred = auth.callbacks.read_first(
                item.id,
                null,
                null,
                auth.allocator,
                auth.io,
            ) catch {
                continue;
            };
            defer cred.deinit(auth.allocator);
            // If the credential was created by this authenticator: Return.

            const policy = cred.policy;
            if (.userVerificationRequired != policy) {
                var userPresentFlagValue = false;
                if (mcp.pinUvAuthParam) |_| {
                    userPresentFlagValue = auth.token.getUserPresentFlagValue();
                } else { // e.g. set because of built in uv
                    userPresentFlagValue = up_response;
                }

                if (!userPresentFlagValue) {
                    _ = auth.callbacks.up(
                        "Registration Failed: Credential Excluded",
                        mcp.user,
                        mcp.rp,
                        auth.allocator,
                        auth.io,
                    );
                    status.* = fido.ctap.StatusCodes.ctap2_err_credential_excluded;
                    return error.CredentialExcluded;
                } else {
                    status.* = fido.ctap.StatusCodes.ctap2_err_credential_excluded;
                    return error.CredentialExcluded;
                }
            } else {
                if (uv_response) {
                    var userPresentFlagValue = false;
                    if (mcp.pinUvAuthParam) |_| {
                        userPresentFlagValue = auth.token.getUserPresentFlagValue();
                    } else { // e.g. set because of built in uv
                        userPresentFlagValue = up_response;
                    }

                    if (!userPresentFlagValue) {
                        _ = auth.callbacks.up(
                            "Registration Failed: Credential Excluded",
                            mcp.user,
                            mcp.rp,
                            auth.allocator,
                            auth.io,
                        );
                        status.* = fido.ctap.StatusCodes.ctap2_err_credential_excluded;
                        return error.CredentialExcluded;
                    } else {
                        status.* = fido.ctap.StatusCodes.ctap2_err_credential_excluded;
                        return error.CredentialExcluded;
                    }
                } else {
                    // (implying user verification was not collected in Step 11),
                    // remove the credential from the excludeList and continue parsing
                    // the rest of the list.
                    continue;
                }
            }
        }
    }

    // ++++++++++++++++++++++++++++++++++++++++
    // 13. SEE Step 11
    // ++++++++++++++++++++++++++++++++++++++++

    // ++++++++++++++++++++++++++++++++++++++++
    // 14
    // ++++++++++++++++++++++++++++++++++++++++

    if (up) {
        if (mcp.pinUvAuthParam != null) {
            if (!auth.token.getUserPresentFlagValue()) {
                if (auth.callbacks.up(
                    "Registration: Verification Failed",
                    mcp.user,
                    mcp.rp,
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
                    "Registration: Verification Failed",
                    mcp.user,
                    mcp.rp,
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
    // 15. Process extensions
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    var extensions = fido.ctap.extensions.Extensions{};

    // Credential Creation Policy
    var policy = fido.ctap.extensions.CredentialCreationPolicy.userVerificationOptional;

    if (mcp.extensions) |ext| {
        if (ext.credProtect) |pol| {
            policy = pol;
        }
    }
    // We will always set a policy
    extensions.credProtect = policy;

    // HMAC Secret Extension
    var new_hms: ?struct { [32]u8, [32]u8 } = null;
    if (mcp.extensions) |ext| blk: {
        if (ext.@"hmac-secret") |hms| {
            switch (hms) {
                .create => |create_hms| {
                    if (create_hms) { // Platform request creation of an HMAC secret
                        std.log.info("creating hmac-secret values", .{});

                        // Create two random 32-byte values using CSPRNG
                        var k1: [32]u8 = undefined;
                        var k2: [32]u8 = undefined;

                        // TODO
                        // we should probably replace this with random secure
                        // in the future. But random also uses a CSPRNG by default.
                        auth.io.random(&k1);
                        auth.io.random(&k2);

                        new_hms = .{ k1, k2 };

                        // Also set `"hmac-secret": true` in the response.
                        extensions.@"hmac-secret" = .{ .create = true };
                    }
                },
                else => break :blk, // This shouldn't be used during creation
            }
        }
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 16. Create a new credential
    // ++++++++++++++++++++++++++++++++++++++++++++++++

    const key_pair = auth.callbacks.gen_key(
        alg,
        allocator,
        auth.io,
    ) catch |e| {
        std.log.err("makeCredential: failed to generate key with alg: {any} ({any})", .{ alg, e });
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };

    var entry = fido.ctap.authenticator.Credential{
        .id = auth.callbacks.gen_cred_id(allocator, auth.io) catch {
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return error.Other;
        },
        .user = try mcp.user.copy(allocator),
        .rp = try mcp.rp.copy(allocator),
        .sign_count = 0, // the first signature will be included in the response
        .key = key_pair,
        .created = std.Io.Timestamp.now(auth.io, .real).toMilliseconds(),
        // the credential might be backed up [Y/n]
        .be = auth.general_backup_eligibility,
        // We just created the credential, i.e. it hasn't been backed up yet
        .bs = false,
    };
    //defer entry.deinit(auth.allocator);

    entry.policy = policy;

    // If the HMAC secret extension has been requested
    if (new_hms) |hms| {
        entry.cred_random_with_uv = hms.@"0";
        entry.cred_random_without_uv = hms.@"1";
    }

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 17. + 18. Store credential
    // ++++++++++++++++++++++++++++++++++++++++++++++++
    if (rk) outer: {
        std.log.info("MakeCredential: creating resident key", .{});
        entry.discoverable = true;

        var credential = auth.callbacks.read_first(
            null,
            mcp.rp.id,
            null,
            auth.allocator,
            auth.io,
        ) catch {
            break :outer;
        };

        while (true) {
            if (std.mem.eql(u8, credential.user.id, entry.user.id)) {
                // If a credential for the same rp.id and account ID already exists
                // on the authenticator, overwrite that credential.
                std.log.warn("makeCredential: rk with the same user and rp id already exist", .{});
                std.log.info("makeCredential: overwriting existing credentials with id {s}", .{
                    credential.id,
                });
                // `credential` is owned by auth.allocator and freed below, so
                // copy the id into the request arena.
                entry.id = allocator.dupe(u8, credential.id) catch |e| {
                    credential.deinit(auth.allocator);
                    status.* = fido.ctap.StatusCodes.ctap1_err_other;
                    return e;
                };
                credential.deinit(auth.allocator);
                break :outer;
            } else {
                credential.deinit(auth.allocator);
            }

            credential = auth.callbacks.read_next(
                auth.allocator,
                auth.io,
            ) catch {
                break :outer;
            };
        }
    }

    auth.callbacks.write(
        entry,
        auth.allocator,
        auth.io,
    ) catch |err| {
        std.log.err("makeCredential: unable to create credential ({any})", .{err});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };

    // ++++++++++++++++++++++++++++++++++++++++++++++++
    // 19. Create attestation statement
    // ++++++++++++++++++++++++++++++++++++++++++++++++

    // Process `hmac-secret-mc` extension
    if (mcp.extensions) |exts| {
        if (exts.@"hmac-secret-mc") |hms| {
            switch (hms) {
                .get => |hmsget| {
                    std.log.info("generating hmac-secret-mc", .{});

                    var stat: fido.ctap.StatusCodes = .ctap1_err_success;

                    // We don't support pinUv version 1 with this impl, this
                    // means the client MUST provide the pinUvAuthProtocol
                    // version with the extension request.
                    if (hmsget.pinUvAuthProtocol == null or hmsget.pinUvAuthProtocol.? != .V2) {
                        std.log.err("pinUvAuthProtocol not specified or supported", .{});
                        status.* = .ctap2_err_pin_auth_invalid;
                        return error.PinAuthInvalid;
                    }

                    // If "up" is set to false, authenticator returns
                    // CTAP2_ERR_UNSUPPORTED_OPTION
                    if (!up) {
                        std.log.err("up = false", .{});
                        status.* = .ctap2_err_unsupported_option;
                        return error.UnsupportedOption;
                    }

                    const hms_value = hmsget.generate(
                        &stat,
                        auth,
                        &entry,
                        uv_response, // uv is checked internally
                    );

                    if (stat != .ctap1_err_success) {
                        std.log.err("hmac-secret-mc failed: {any}", .{stat});
                        status.* = stat;
                        return error.Other;
                    }

                    if (hms_value) |v| {
                        extensions.@"hmac-secret-mc" = .{ .output = v };
                    }
                },
                else => {},
            }
        }
    }

    // Depending on the key (e.g., ES256 vs ML-DSA) the key siza varies between 256 bytes
    // and > 4KB.
    var cose_public_key = std.Io.Writer.Allocating.init(allocator);
    //defer cose_public_key.deinit();

    const pub_key = entry.key.copySecure(allocator) catch |err| {
        std.log.err("makeCredential: unable to copy public key ({any})", .{err});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };
    //defer pub_key.deinit(auth.allocator);

    cbor.DataItem.encode(
        &cose_public_key.writer,
        pub_key,
        .{ .enum_serialization_type = .Integer },
    ) catch {
        std.log.err("MakeCredential: cose public key serialization error", .{});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };

    var auth_data = fido.common.AuthenticatorData{
        .rpIdHash = undefined,
        .flags = .{
            .up = if (up_response) 1 else 0,
            .rfu1 = 0,
            .uv = if (uv_response) 1 else 0,
            .be = if (entry.be) 1 else 0,
            .bs = if (entry.bs) 1 else 0,
            .rfu2 = 0,
            .at = 1, // self attestation
            .ed = 1, // auth data contains extensions = 1, no extensions = 0
        },
        .signCount = 0,
        .attestedCredentialData = fido.common.AttestedCredentialData.new(
            auth.settings.aaguid,
            entry.id,
            cose_public_key.written(),
            allocator,
        ) catch {
            std.log.err("MakeCredential: attested credential data", .{});
            status.* = fido.ctap.StatusCodes.ctap1_err_other;
            return error.Other;
        },
        .extensions = extensions,
    };
    //defer auth_data.deinit(auth.allocator);

    std.crypto.hash.sha2.Sha256.hash( // calculate rpId hash
        mcp.rp.id,
        &auth_data.rpIdHash,
        .{},
    );

    const stmt = switch (auth.attestation) {
        .Self => blk: {
            var ad = std.Io.Writer.Allocating.init(allocator);
            //defer ad.deinit();

            auth_data.encode(&ad.writer) catch |e| {
                std.log.err("makeCredential: auth data encoding error ({any})", .{e});
                status.* = fido.ctap.StatusCodes.ctap1_err_other;
                return error.Other;
            };

            const sig = entry.key.sign(
                &.{
                    ad.written(),
                    &mcp.clientDataHash,
                },
                allocator,
                .{
                    .sig_format = .fido,
                },
            ) catch {
                std.log.err("MakeCredential: self signature error", .{});
                status.* = fido.ctap.StatusCodes.ctap1_err_other;
                return error.Other;
            };

            break :blk fido.common.AttestationStatement{ .@"packed" = .{
                .alg = alg,
                .sig = sig,
            } };
        },
        else => blk: {
            break :blk fido.common.AttestationStatement{
                .none = .{},
            };
        },
    };
    //defer stmt.deinit(auth.allocator);

    const ao = fido.ctap.response.MakeCredential{
        .fmt = fido.common.AttestationStatementFormatIdentifiers.@"packed",
        .authData = auth_data,
        .attStmt = stmt,
    };

    cbor.DataItem.encode(out, ao, .{
        .allocator = allocator,
    }) catch |e| {
        std.log.err("MakeCredential: response serialization error ({any})", .{e});
        status.* = fido.ctap.StatusCodes.ctap1_err_other;
        return error.Other;
    };

    status.* = fido.ctap.StatusCodes.ctap1_err_success;
}
