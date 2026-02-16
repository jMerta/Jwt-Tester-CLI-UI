use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidToken,
    InvalidSignature,
    InvalidClaims,
    InvalidKey,
    Internal,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::InvalidToken => write!(f, "invalid token"),
            ErrorKind::InvalidSignature => write!(f, "invalid signature"),
            ErrorKind::InvalidClaims => write!(f, "invalid claims"),
            ErrorKind::InvalidKey => write!(f, "invalid key"),
            ErrorKind::Internal => write!(f, "internal error"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub kind: ErrorKind,
    pub message: String,
    pub details: Option<Value>,
    pub hint: Option<String>,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            details: None,
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn invalid_token(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidToken, message)
    }

    pub fn invalid_signature(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidSignature, message)
    }

    pub fn invalid_claims(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidClaims, message)
    }

    pub fn invalid_key(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidKey, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    pub fn code(&self) -> &'static str {
        match self.kind {
            ErrorKind::InvalidToken => "INVALID_TOKEN",
            ErrorKind::InvalidSignature => "INVALID_SIGNATURE",
            ErrorKind::InvalidClaims => "INVALID_CLAIMS",
            ErrorKind::InvalidKey => "INVALID_KEY",
            ErrorKind::Internal => "INTERNAL_ERROR",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self.kind {
            ErrorKind::InvalidToken => 10,
            ErrorKind::InvalidSignature => 11,
            ErrorKind::InvalidClaims => 12,
            ErrorKind::InvalidKey => 13,
            ErrorKind::Internal => 14,
        }
    }

    pub fn as_json(&self) -> Value {
        let mut error = json!({
            "code": self.code(),
            "message": self.message,
        });
        if let Some(details) = &self.details {
            error["details"] = details.clone();
        }
        if let Some(hint) = &self.hint {
            error["hint"] = json!(hint);
        }
        json!({ "ok": false, "error": error })
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(hint) = &self.hint {
            write!(f, " (hint: {})", hint)?;
        }
        Ok(())
    }
}

impl std::error::Error for AppError {}

impl From<jsonwebtoken::errors::Error> for AppError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        use jsonwebtoken::errors::ErrorKind as JwtErr;
        match err.kind() {
            JwtErr::InvalidSignature => AppError::invalid_signature(err.to_string())
                .with_hint("verify the signing key matches the key used to create the token"),
            JwtErr::ExpiredSignature => AppError::invalid_claims(err.to_string())
                .with_hint("use --ignore-exp to skip expiration checks, or re-issue the token"),
            JwtErr::ImmatureSignature => AppError::invalid_claims(err.to_string())
                .with_hint("the token's nbf (not before) claim is in the future"),
            JwtErr::InvalidIssuer => AppError::invalid_claims(err.to_string())
                .with_hint("the --iss value does not match the token's iss claim"),
            JwtErr::InvalidAudience => AppError::invalid_claims(err.to_string())
                .with_hint("the --aud value is not present in the token's aud claim"),
            JwtErr::InvalidSubject => AppError::invalid_claims(err.to_string())
                .with_hint("the --sub value does not match the token's sub claim"),
            JwtErr::MissingRequiredClaim(_) => AppError::invalid_claims(err.to_string()),
            JwtErr::InvalidToken => AppError::invalid_token(err.to_string())
                .with_hint("ensure the token has three dot-separated segments (header.payload.signature)"),
            JwtErr::Base64(_) => AppError::invalid_token(err.to_string())
                .with_hint("the token contains invalid base64 encoding"),
            JwtErr::Json(_) | JwtErr::Utf8(_) => {
                AppError::invalid_token(err.to_string())
            }
            JwtErr::InvalidAlgorithm => AppError::invalid_key(err.to_string())
                .with_hint("the key type does not match the algorithm; check --alg"),
            JwtErr::MissingAlgorithm | JwtErr::InvalidAlgorithmName => {
                AppError::invalid_key(err.to_string())
                    .with_hint("specify an algorithm with --alg (e.g. hs256, rs256, es256)")
            }
            JwtErr::InvalidKeyFormat => AppError::invalid_key(err.to_string())
                .with_hint("check that the key is in the correct format (PEM or DER) for the algorithm"),
            JwtErr::InvalidEcdsaKey => AppError::invalid_key(err.to_string())
                .with_hint("ensure the EC key matches the curve (P-256 for ES256, P-384 for ES384)"),
            JwtErr::InvalidRsaKey(_) => AppError::invalid_key(err.to_string())
                .with_hint("ensure the RSA key is valid PKCS#1 or PKCS#8 format"),
            JwtErr::RsaFailedSigning | JwtErr::Crypto(_) => AppError::internal(err.to_string()),
            _ => AppError::internal(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AppError, ErrorKind};
    use serde_json::json;

    #[test]
    fn codes_and_exit_codes_match() {
        let err = AppError::invalid_token("oops");
        assert_eq!(err.code(), "INVALID_TOKEN");
        assert_eq!(err.exit_code(), 10);

        let err = AppError::invalid_signature("sig");
        assert_eq!(err.code(), "INVALID_SIGNATURE");
        assert_eq!(err.exit_code(), 11);

        let err = AppError::invalid_claims("claims");
        assert_eq!(err.code(), "INVALID_CLAIMS");
        assert_eq!(err.exit_code(), 12);

        let err = AppError::invalid_key("key");
        assert_eq!(err.code(), "INVALID_KEY");
        assert_eq!(err.exit_code(), 13);

        let err = AppError::internal("boom");
        assert_eq!(err.code(), "INTERNAL_ERROR");
        assert_eq!(err.exit_code(), 14);
    }

    #[test]
    fn as_json_includes_details_when_set() {
        let mut err = AppError::new(ErrorKind::InvalidToken, "bad");
        err.details = Some(json!({ "field": "value" }));
        let value = err.as_json();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "INVALID_TOKEN");
        assert_eq!(value["error"]["details"]["field"], "value");
    }

    #[test]
    fn error_kind_display() {
        assert_eq!(ErrorKind::InvalidToken.to_string(), "invalid token");
        assert_eq!(ErrorKind::InvalidSignature.to_string(), "invalid signature");
        assert_eq!(ErrorKind::InvalidClaims.to_string(), "invalid claims");
        assert_eq!(ErrorKind::InvalidKey.to_string(), "invalid key");
        assert_eq!(ErrorKind::Internal.to_string(), "internal error");
    }

    #[test]
    fn with_hint_sets_hint_and_shows_in_display() {
        let err = AppError::invalid_key("bad format").with_hint("use PEM format");
        assert_eq!(err.hint.as_deref(), Some("use PEM format"));
        assert_eq!(err.to_string(), "bad format (hint: use PEM format)");
    }

    #[test]
    fn as_json_includes_hint_when_set() {
        let err = AppError::invalid_key("bad key").with_hint("try --key-format pem");
        let value = err.as_json();
        assert_eq!(value["error"]["hint"], "try --key-format pem");
    }

    #[test]
    fn as_json_omits_hint_when_absent() {
        let err = AppError::invalid_key("bad key");
        let value = err.as_json();
        assert!(value["error"]["hint"].is_null());
    }

    #[test]
    fn from_jwt_error_includes_hints() {
        use jsonwebtoken::errors::ErrorKind as JwtErr;
        let jwt_err = jsonwebtoken::errors::Error::from(JwtErr::ExpiredSignature);
        let app_err = AppError::from(jwt_err);
        assert!(app_err.hint.is_some());
        assert!(app_err.hint.unwrap().contains("ignore-exp"));
    }
}
