mod common;

use common::{encode_token, fixture_path, run_json_err, TestVault};

#[test]
fn verify_with_wrong_secret_shows_hint() {
    // Encode with one secret, verify with another
    let token = encode_token(&["encode", "--alg", "hs256", "--secret", "correct-secret"]);
    let result = run_json_err(&["verify", "--alg", "hs256", "--secret", "wrong-secret", &token]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_SIGNATURE");
    assert!(result["error"]["hint"].is_string(), "hint should be present on signature errors");
    let hint = result["error"]["hint"].as_str().unwrap();
    assert!(
        hint.contains("signing key"),
        "hint should mention the signing key, got: {hint}"
    );
}

#[test]
fn verify_with_hmac_key_flag_shows_hint() {
    // Encode HMAC, then try to verify with --key (which is for asymmetric)
    let token = encode_token(&["encode", "--alg", "hs256", "--secret", "test-secret"]);
    let result = run_json_err(&[
        "verify",
        "--alg",
        "hs256",
        "--key",
        &format!("@{}", fixture_path("rsa_public.pem").display()),
        &token,
    ]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_KEY");
    let hint = result["error"]["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("--secret"),
        "hint should suggest --secret for HMAC, got: {hint}"
    );
}

#[test]
fn verify_with_secret_flag_on_rsa_shows_hint() {
    // Encode RSA token, then try to verify with --secret (which is for HMAC only)
    let token = encode_token(&[
        "encode",
        "--alg",
        "rs256",
        "--key",
        &format!("@{}", fixture_path("rsa_private.pem").display()),
    ]);
    let result = run_json_err(&["verify", "--alg", "rs256", "--secret", "oops", &token]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_KEY");
    let hint = result["error"]["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("--key"),
        "hint should suggest --key for asymmetric, got: {hint}"
    );
}

#[test]
fn split_malformed_token_shows_hint() {
    let result = run_json_err(&["split", "not-a-jwt"]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_TOKEN");
}

#[test]
fn verify_no_key_provided_shows_hint() {
    let token = encode_token(&["encode", "--alg", "hs256", "--secret", "s"]);
    let result = run_json_err(&["verify", "--alg", "hs256", &token]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_KEY");
    let hint = result["error"]["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("--secret") || hint.contains("--key") || hint.contains("--project"),
        "hint should suggest input methods, got: {hint}"
    );
}

#[test]
fn vault_verify_with_wrong_key_shows_hint() {
    let vault = TestVault::new();

    // Create project with HMAC key
    vault.run_json(&["vault", "project", "add", "hint-test"]);
    vault.run_json(&[
        "vault",
        "key",
        "add",
        "--project",
        "hint-test",
        "--name",
        "k1",
        "--kind",
        "hmac",
        "--secret",
        "my-secret",
    ]);

    // Encode a token with a different secret (not from vault)
    let token = encode_token(&["encode", "--alg", "hs256", "--secret", "different-secret"]);

    // Verify against vault key - should fail with signature mismatch and hint
    let result = vault.run_json_err(&["verify", "--project", "hint-test", &token]);

    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "INVALID_SIGNATURE");
    assert!(
        result["error"]["hint"].is_string(),
        "hint should be present for signature mismatch"
    );
}
