# Secure Secret and Key Storage / Rotation

## Storage
1. Prefer a cloud KMS, HSM, or dedicated secrets manager over files or environment variables.
2. Apply least-privilege access, workload identity, MFA for administrators, and separate duties for key administrators and application operators.
3. Keep private keys non-exportable where possible. If file-based storage is unavoidable, encrypt at rest, restrict file permissions (e.g. 0600), protect backups, and monitor access.
4. Never commit keys, passwords, `.env` files, demo-output folders, or production credentials to Git.
5. Separate development, staging, and production keys. Do not reuse keys across environments or purposes.

## Rotation
1. Assign each key a unique key ID and version; record creation, activation, rotation, retirement, and destruction timestamps.
2. Use overlapping key versions during planned rotation: new writes use the active key; reads can use approved previous versions until migration completes.
3. Re-wrap data-encryption keys when rotating a KMS wrapping key. Re-encrypt data when the data-encryption key itself must change.
4. Revoke and rotate immediately after suspected compromise, personnel access changes, or exposure in logs/repositories.
5. Test recovery and rotation procedures. Retain old keys only as long as required to decrypt retained data, then securely destroy them under policy.

## Operational safeguards
- Monitor KMS/secret access and alert on anomalous use.
- Keep audit logs free of secret values.
- Define backup, recovery, revocation, and incident-response procedures.
- Review algorithms and parameters periodically against current organizational standards.
