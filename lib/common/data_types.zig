const cbor = @import("zbor");
const fido = @import("../main.zig");

const AuthenticatorTransports = fido.common.AuthenticatorTransports;
const PublicKeyCredentialDescriptor = fido.common.PublicKeyCredentialDescriptor;
const AttestationStatementFormatIdentifiers = fido.common.AttestationStatementFormatIdentifiers;
const PublicKeyCredentialParameters = fido.common.PublicKeyCredentialParameters;
