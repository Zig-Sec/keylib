//! This is a template for implementing your own FIDO2 authenticator based on keylib.
//!
//! Because of Uhid, this example works only under Linux.
//!
//! Please run the following script for Uhid to work properly:
//! ```bash
//! # Create a new group called fido
//! getent group fido || (groupadd fido && usermod -a -G fido $SUDO_USER)
//!
//! # Add uhid to the list of modules to load during boot
//! echo "uhid" > /etc/modules-load.d/fido.conf
//!
//! # Create a udev rule that allows all users that belong to the group fido to access /dev/uhid
//! echo 'KERNEL=="uhid", GROUP="fido", MODE="0660"' > /etc/udev/rules.d/90-uinput.rules
//! udevadm control --reload-rules && udevadm trigger
//! ```
//!
//! While this library allows you to implement a authenticator quite
//! easily as seen below you can also just use the data structures and build one
//! from scratch yourself.

const std = @import("std");
const keylib = @import("keylib");
const cbor = @import("zbor");
const uhid = @import("uhid");
const dt = keylib.common.dt;

var gpa = std.heap.DebugAllocator(.{}){};
const allocator = gpa.allocator();

pub fn main(init: std.process.Init) !void {
    defer _ = gpa.detectLeaks();

    defer {
        for (data_set.items) |*item| item.deinit(allocator);
        data_set.deinit(allocator);
        // State of an unfinished read_first/read_next iteration.
        if (fetch_id) |id| allocator.free(id);
        if (fetch_rp) |rp| allocator.free(rp);
    }

    // The Auth struct is the most important part of your authenticator. It defines
    // its capabilities and behavior.
    var auth = keylib.ctap.authenticator.Auth{
        // The callbacks are the interface between the authenticator and the rest of the application (see below).
        .callbacks = callbacks,
        // The commands map from a command code to a command function. All functions have the
        // same interface and you can implement your own to extend the authenticator beyond
        // the official spec, e.g. add a command to store passwords.
        //.commands = &.{
        //    .{ .cmd = 0x01, .cb = keylib.ctap.commands.authenticator.authenticatorMakeCredential },
        //    .{ .cmd = 0x02, .cb = keylib.ctap.commands.authenticator.authenticatorGetAssertion },
        //    .{ .cmd = 0x04, .cb = keylib.ctap.commands.authenticator.authenticatorGetInfo },
        //    .{ .cmd = 0x06, .cb = keylib.ctap.commands.authenticator.authenticatorClientPin },
        //    .{ .cmd = 0x0b, .cb = keylib.ctap.commands.authenticator.authenticatorSelection },
        //},
        // The settings are returned by a getInfo request and describe the capabilities
        // of your authenticator. Make sure your configuration is valid based on the
        // CTAP2 spec!
        .settings = .{
            // Those are the FIDO2 spec you support
            .versions = &.{
                .FIDO_2_0,
                .FIDO_2_1,
                .FIDO_2_2,
            },
            // The extensions are defined as strings which should make it easy to extend
            // the authenticator (in combination with a new command).
            .extensions = &.{
                "credProtect",
                "hmac-secret",
                "hmac-secret-mc",
            },
            // This should be unique for all models of the same authenticator.
            .aaguid = "\x6f\x15\x82\x74\xaa\xb6\x44\x3d\x9b\xcf\x8a\x3f\x69\x29\x7c\x88".*,
            .options = .{
                // We don't support the credential management command. If you want to
                // then you need to implement it yourself and add it to commands and
                // set this flag to true.
                .credMgmt = false,
                // We support discoverable credentials, a.k.a resident keys, a.k.a passkeys
                .rk = true,
                // We support built in user verification (see the callback below)
                .uv = true,
                // This is a platform authenticator even if we use usb for ipc
                .plat = true,
                // We don't support client pin but you could also add the command
                // yourself and set this to false (not initialized) or true (initialized).
                .clientPin = null,
                // We support pinUvAuthToken
                .pinUvAuthToken = true,
                // If you want to enforce alwaysUv you also have to set this to true.
                .alwaysUv = false,
            },
            // The pinUvAuth protocol to support. This library implements V1 and V2.
            .pinUvAuthProtocols = &.{.V2},
            // The transports your authenticator supports.
            .transports = &.{.usb},
            // The algorithms you support.
            .algorithms = &.{
                .{ .alg = .@"ML-DSA-65" },
                .{ .alg = .@"ML-DSA-44" },
                .{ .alg = .Es256 },
            },
            .firmwareVersion = 0xcafe,
            .remainingDiscoverableCredentials = 100,
        },
        // Here we initialize the pinUvAuth token data structure wich handles the generation
        // and management of pinUvAuthTokens.
        .token = keylib.ctap.pinuv.PinUvAuth.v2(init.io, allocator),
        // The Io interface provides the following:
        // - Cryptographically Secure Pseudo Random Number Generator (CSPRNG)
        // - Timestamps
        .io = init.io,
        .allocator = allocator,
        // If you don't want to increment the sign counts
        // of credentials (e.g. because you sync them between devices)
        // set this to true.
        .constSignCount = true,
        // If you plan on implementing some backup strategy for your
        // credentials, set this flag to `true`. This will set the `be`
        // flag for all credentials.
        //
        // Don't forget to also set the `bs` flag for a credential after
        // you've backed it up. You can also set the `bs` flag back to
        // `false` but once you've set the `be` flag of a credential,
        // you may not change it!
        .general_backup_eligibility = true,
    };
    defer auth.deinit();

    try auth.init();

    // Here we instantiate a CTAPHID handler.
    var ctaphid = keylib.ctap.transports.ctaphid.authenticator.CtapHid.init(allocator, init.io);
    defer ctaphid.deinit();

    // We use the uhid module on linux to simulate a USB device. If you use
    // tinyusb or something similar you have to adapt the code.
    var u = uhid.Uhid.open(init.io, "FIDO2 keylib example authenticator") catch {
        std.log.err("{s}", .{uhid_error_message});
        return;
    };
    defer u.close();

    // Pressing Ctrl+D (EOF on stdin) terminates the main loop gracefully, i.e. all
    // deferred cleanup runs and the DebugAllocator reports potential memory leaks.
    // We only watch stdin if it's a terminal; otherwise (e.g. stdin redirected
    // from /dev/null) we would read EOF immediately and exit right away.
    const stdin = std.Io.File.stdin();
    const watch_stdin = stdin.isTty(init.io) catch false;
    if (watch_stdin) std.log.info("press Ctrl+D to stop the authenticator", .{});

    // This is the main loop
    while (true) {
        // Checked between requests, so a request that is being processed
        // always completes before we shut down.
        if (watch_stdin and stdinClosed(stdin)) {
            std.log.info("received Ctrl+D, shutting down", .{});
            break;
        }

        // We read in usb packets with a size of 64 bytes.
        var buffer: [64]u8 = @splat(0);
        if (u.read(&buffer)) |packet| {

            // Those packets are passed to the CTAPHID handler who assembles
            // them into a CTAPHID message.
            var response = ctaphid.handle(packet);
            // Once a message is complete (or an error has occured) you
            // get a response.
            if (response) |*res| blk: {
                switch (res.cmd) {
                    // Here we check if its a cbor message and if so, pass
                    // it to the handle() function of our authenticator.
                    .cbor => {
                        var out: [7609]u8 = undefined;

                        var auth_future = init.io.async(
                            keylib.ctap.authenticator.Auth.handle,
                            .{
                                &auth,
                                &out,
                                res.getData(),
                            },
                        );
                        var keep_alive_future = init.io.async(
                            doKeepAliveLoop,
                            .{ init.io, res.cid, &u },
                        );

                        const r: []const u8 = auth_future.await(init.io);
                        keep_alive_future.cancel(init.io) catch {};

                        @memcpy(res._data[0..r.len], r);
                        res.len = r.len;
                    },
                    else => {},
                }

                var iter = res.iterator();
                // Here we iterate over the response packets of our authenticator.
                while (iter.next()) |p| {
                    u.write(p) catch |e| {
                        std.log.warn("error during packet write: {any}", .{e});
                        break :blk;
                    };

                    // hidraw buffers only 63 reports per reader and silently drops the rest.
                    // uhid has no backpressure, so pace like a full-speed USB endpoint.
                    init.io.sleep(.fromMilliseconds(1), .awake) catch {};
                }
            }
        }

        init.io.sleep(std.Io.Duration.fromMilliseconds(25), .real) catch {};
    }
}

/// Returns `true` if stdin reached EOF, i.e. the user pressed Ctrl+D.
///
/// Never blocks: stdin is polled with a timeout of 0 and only read if data
/// (or EOF) is available. Lines typed by the user are read and discarded.
fn stdinClosed(stdin: std.Io.File) bool {
    var fds = [_]std.posix.pollfd{.{
        .fd = stdin.handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const n = std.posix.poll(&fds, 0) catch return false;
    if (n == 0) return false;

    // The terminal went away (e.g. the terminal window was closed).
    if (fds[0].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR) != 0) return true;

    // In canonical terminal mode Ctrl+D on an empty line makes read() return 0.
    var buf: [256]u8 = undefined;
    const len = std.posix.read(stdin.handle, &buf) catch return false;
    return len == 0;
}

fn doKeepAliveLoop(io: std.Io, cid: u32, u: *uhid.Uhid) !void {
    // CID (4) || CMD (1) || BCNTH (1) || BCNTL (1) || DATA
    var buffer: [64]u8 = undefined;
    std.mem.writeInt(u32, buffer[0..4], cid, .big);
    buffer[4] = 0x3b | 0b10000000; // CTAPHID_KEEPALIVE
    buffer[5] = 0;
    buffer[6] = 1;
    buffer[7] = 1; // The authenticator is still processing the current request.

    while (true) {
        try io.sleep(.fromMilliseconds(50), .awake);

        var read_buffer: [64]u8 = @splat(0);
        if (u.read(&read_buffer)) |packet| {
            const cid2 = std.mem.readInt(u32, packet[0..4], .big);
            std.log.debug("{x}", .{packet});
            if (cid2 == cid) std.log.debug("cid: {d}", .{cid});
            if (packet[4] & 0b0111111 == 0x11) std.log.warn("received CTAPHID_CANCEL from cid '{d}'", .{cid});
        }

        try u.write(&buffer);
        std.log.debug("CTAPHID_KEEPALIVE", .{});
    }
}

// /////////////////////////////////////////
// Data
// /////////////////////////////////////////

// For this example we use a volatile storage solution for our credentials.
var data_set: std.ArrayListUnmanaged(Credential) = .empty;
var fetch_index: ?usize = null;
var fetch_id: ?[]const u8 = null;
var fetch_rp: ?[]const u8 = null;

// /////////////////////////////////////////
// Auth
//
// Below you can see all the callbacks you have to implement
// (that are expected by the default command functions). Make
// sure you allocate memory with the same allocator that you
// passed to the Auth sturct.
//
// How you check user presence, conduct user verification or
// store the credentials is up to you.
// /////////////////////////////////////////

const UpResult = keylib.ctap.authenticator.callbacks.UpResult;
const UvResult = keylib.ctap.authenticator.callbacks.UvResult;
const Error = keylib.ctap.authenticator.callbacks.Error;
const Credential = keylib.ctap.authenticator.Credential;
const CallbackError = keylib.ctap.authenticator.callbacks.CallbackError;
const Meta = keylib.ctap.authenticator.Meta;

pub fn my_uv(
    /// Information about the context (e.g., make credential)
    info: []const u8,
    /// Information about the user (e.g., `David Sugar (david@example.com)`)
    user: ?keylib.common.User,
    /// Information about the relying party (e.g., `Github (github.com)`)
    rp: ?keylib.common.RelyingParty,
    /// The pinHash can be used for comparison with the stored PIN hash
    /// when using PIN based authentication.
    pinHash: ?[]const u8,
    a: std.mem.Allocator,
    io: std.Io,
) UvResult {
    _ = info;
    _ = user;
    _ = rp;
    _ = pinHash;
    _ = a;
    _ = io;

    // The authenticator backend is only started if a correct password has been provided
    // so we return Accepted. As this state may last for multiple minutes it's important
    // that we ask for user presence, i.e. we DONT return AcceptedWithUp!
    //
    // TODO: "logout after being inactive for m minutes"
    return UvResult.Accepted;
}

pub fn my_up(
    /// Information about the context (e.g., make credential)
    info: []const u8,
    /// Information about the user (e.g., `David Sugar (david@example.com)`)
    user: ?keylib.common.User,
    /// Information about the relying party (e.g., `Github (github.com)`)
    rp: ?keylib.common.RelyingParty,
    a: std.mem.Allocator,
    io: std.Io,
) UpResult {
    _ = info;
    _ = user;
    _ = rp;
    _ = a;
    _ = io;

    return UpResult.Accepted;
}

pub fn my_read_first(
    id: ?[]const u8,
    rp: ?[]const u8,
    hash: ?[32]u8,
    a: std.mem.Allocator,
    io: std.Io,
) CallbackError!Credential {
    // The hash is mostly relevant for credential management
    // because the client will only send a SHA256(rpId).
    _ = hash;
    _ = io;

    std.log.info("my_first_read: {s}, {s}", .{
        if (id) |uid| uid else "n.a.",
        if (rp) |rpid| rpid else "n.a.",
    });

    if (id != null) {
        if (fetch_id) |id_| {
            a.free(id_);
            fetch_id = null;
        }
        fetch_id = try a.dupe(u8, id.?);
        fetch_index = 0;

        while (fetch_index.? < data_set.items.len) : (fetch_index.? += 1) {
            if (std.mem.eql(u8, data_set.items[fetch_index.?].id, id.?)) {
                const v = data_set.items[fetch_index.?];
                fetch_index.? += 1;
                if (fetch_index.? >= data_set.items.len) {
                    a.free(fetch_id.?);
                    fetch_id = null;
                    fetch_index = null;
                }
                return try v.copy(a);
            }
        }

        return error.DoesNotExist;
    } else if (rp != null) {
        if (fetch_rp) |rp_| {
            a.free(rp_);
            fetch_rp = null;
        }
        fetch_rp = try a.dupe(u8, rp.?);
        fetch_index = 0;

        while (fetch_index.? < data_set.items.len) : (fetch_index.? += 1) {
            if (std.mem.eql(u8, data_set.items[fetch_index.?].rp.id, rp.?)) {
                const v = data_set.items[fetch_index.?];
                fetch_index.? += 1;
                if (fetch_index.? >= data_set.items.len) {
                    if (fetch_rp) |rp_| {
                        a.free(rp_);
                        fetch_rp = null;
                    }
                    fetch_index = null;
                }
                return try v.copy(a);
            }
        }

        return error.DoesNotExist;
    } else {
        fetch_index = 0;

        if (fetch_index.? < data_set.items.len) {
            const v = data_set.items[fetch_index.?];
            fetch_index.? += 1;
            if (fetch_index.? >= data_set.items.len) {
                fetch_index = null;
            }
            return try v.copy(a);
        } else {
            fetch_index = null;
        }

        return error.DoesNotExist;
    }

    return error.DoesNotExist;
}

pub fn my_read_next(
    a: std.mem.Allocator,
    io: std.Io,
) CallbackError!Credential {
    _ = io;

    std.log.info("my_read_next: {any}, {s}, {s}", .{
        fetch_index,
        if (fetch_id) |uid| uid else "n.a.",
        if (fetch_rp) |rpid| rpid else "n.a.",
    });

    if (fetch_index != null) {
        std.log.info("my_read_next: fetch index not null", .{});
        if (fetch_index.? >= data_set.items.len) {
            fetch_index = null;
            if (fetch_id) |id_| {
                a.free(id_);
                fetch_id = null;
            }
            if (fetch_rp) |rp_| {
                a.free(rp_);
                fetch_rp = null;
            }
            return error.DoesNotExist;
        }

        if (fetch_id) |id| {
            while (fetch_index.? < data_set.items.len) : (fetch_index.? += 1) {
                if (std.mem.eql(u8, data_set.items[fetch_index.?].id, id)) {
                    const v = data_set.items[fetch_index.?];
                    fetch_index.? += 1;
                    if (fetch_index.? >= data_set.items.len) {
                        a.free(id);
                        fetch_id = null;
                        fetch_index = null;
                    }
                    return try v.copy(a);
                }
            }
            return error.DoesNotExist;
        }

        if (fetch_rp) |id| {
            while (fetch_index.? < data_set.items.len) : (fetch_index.? += 1) {
                if (std.mem.eql(u8, data_set.items[fetch_index.?].rp.id, id)) {
                    const v = data_set.items[fetch_index.?];
                    fetch_index.? += 1;
                    if (fetch_index.? >= data_set.items.len) {
                        a.free(id);
                        fetch_rp = null;
                        fetch_index = null;
                    }
                    return try v.copy(a);
                }
            }
            return error.DoesNotExist;
        }
    }

    std.log.info("my_read_next: throw error", .{});
    return error.DoesNotExist;
}

pub fn my_write(
    data: Credential,
    a: std.mem.Allocator,
    io: std.Io,
) CallbackError!void {
    _ = a;
    _ = io;
    var i: usize = 0;

    while (i < data_set.items.len) : (i += 1) {
        if (std.mem.eql(u8, data_set.items[i].id, data.id)) {
            // The data set is not managed by the authenticator instance, i.e.,
            // we don't use the alllocator passed by the authenticator, even though
            // one can use the same allocator.
            data_set.items[i].deinit(allocator);
            data_set.items[i] = data.copy(allocator) catch return error.Other;
            return;
        }
    }

    try data_set.append(allocator, data.copy(allocator) catch return error.Other);
}

pub fn my_delete(
    id: []const u8,
    a: std.mem.Allocator,
    io: std.Io,
) CallbackError!void {
    _ = id;
    _ = a;
    _ = io;
    return error.Other;
}

pub fn my_read_settings(
    a: std.mem.Allocator,
    io: std.Io,
) Meta {
    _ = a;
    _ = io;
    return Meta{};
}

pub fn my_write_settings(
    data: Meta,
    a: std.mem.Allocator,
    io: std.Io,
) void {
    _ = data;
    _ = a;
    _ = io;
}

const callbacks = keylib.ctap.authenticator.callbacks.Callbacks{
    .up = my_up,
    .uv = my_uv,
    .read_first = my_read_first,
    .read_next = my_read_next,
    .write = my_write,
    .delete = my_delete,
    .read_settings = my_read_settings,
    .write_settings = my_write_settings,
};

// MISC

pub fn strlen(s: [*c]const u8) usize {
    var i: usize = 0;
    while (s[i] != 0) : (i += 1) {}
    return i;
}

const uhid_error_message =
    \\Unable to open the file '/dev/uhid'!
    \\Please make sure to setup uhid correctly by running the following script:
    \\```
    \\# Create a new group called fido
    \\getent group fido || (groupadd fido && usermod -a -G fido $SUDO_USER)
    \\
    \\# Add uhid to the list of modules to load during boot
    \\echo "uhid" > /etc/modules-load.d/fido.conf
    \\
    \\# Create a udev rule that allows all users that belong to the group fido to access /dev/uhid
    \\echo 'KERNEL=="uhid", GROUP="fido", MODE="0660"' > /etc/udev/rules.d/90-uinput.rules
    \\udevadm control --reload-rules && udevadm trigger
    \\```
;
