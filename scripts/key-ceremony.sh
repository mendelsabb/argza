#!/bin/sh
# One-time: create the apt/dnf repository signing key and hand it to GitHub, without it ever touching
# this computer's disk. The key is made inside a throwaway container (in memory), sent straight into the
# repository's encrypted Actions secrets, and shown ONCE in your terminal for your password manager.
# Run it yourself, in your own terminal (not through an assistant): ./scripts/key-ceremony.sh
set -eu
REPO=${REPO:-mendelsabb/argza}
command -v docker >/dev/null && command -v gh >/dev/null || { echo "needs docker and gh"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "run: gh auth login"; exit 1; }
c=argza-keygen-$$
trap 'docker rm -f "$c" >/dev/null 2>&1 || true' EXIT INT TERM
echo "Starting a throwaway container (no disk, no network after setup)..."
docker run -d --name "$c" --tmpfs /k:mode=0700 debian:12 sleep 900 >/dev/null
docker exec "$c" sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq gnupg >/dev/null'
docker network disconnect bridge "$c" 2>/dev/null || true
docker exec "$c" sh -c '
set -eu; export GNUPGHOME=/k/gnupg; mkdir -m 700 $GNUPGHOME
head -c 32 /dev/urandom | base64 | tr -d "=+/" | cut -c1-40 > /k/pass
gpg --batch --pinentry-mode loopback --passphrase-file /k/pass --quick-gen-key "argza release signing" rsa4096 sign 2y 2>/dev/null
fpr=$(gpg --list-keys --with-colons | awk -F: "/^fpr/{print \$10; exit}")
echo "$fpr" > /k/fpr
gpg --batch --pinentry-mode loopback --passphrase-file /k/pass --armor --export-secret-keys "$fpr" > /k/secret.asc
gpg --armor --export "$fpr" > /k/public.asc
cp "$GNUPGHOME/openpgp-revocs.d/$fpr.rev" /k/revoke.asc   # gpg writes it when it creates the key
'
docker exec "$c" cat /k/secret.asc | gh secret set ARGZA_GPG_PRIVATE_KEY -R "$REPO"
docker exec "$c" cat /k/pass | gh secret set ARGZA_GPG_PASSPHRASE -R "$REPO"
fpr=$(docker exec "$c" cat /k/fpr)
echo
echo "Done: both secrets are set on $REPO."
echo "Key fingerprint (public, safe to share): $fpr"
echo
echo "Next screen: your BACKUP. Save all three parts in your password manager as one secure note"
echo "named 'argza release signing key'. Nobody else needs it; you need it only to renew or revoke the key."
printf "Press Enter when you are ready to see it..."; read -r _
echo; echo "===== 1. PASSPHRASE ====="; docker exec "$c" cat /k/pass; echo
echo "===== 2. PRIVATE KEY ====="; docker exec "$c" cat /k/secret.asc
echo "===== 3. REVOCATION CERTIFICATE ====="; docker exec "$c" cat /k/revoke.asc
printf "\nSaved it? Press Enter to destroy the container and clear the screen..."; read -r _
docker rm -f "$c" >/dev/null; clear; printf '\033[3J'
echo "Container destroyed, screen cleared. Fingerprint: $fpr"
echo "Tell your assistant this fingerprint (it is public) so it goes into SECURITY.md."
