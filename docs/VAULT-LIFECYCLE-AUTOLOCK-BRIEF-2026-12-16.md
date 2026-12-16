# Wallet lifecycle / session vault / auto-lock brief (2026-12-16)

Pasted brief: UI/vault separation, boot sequence with timestamp validation,
state routing, dApp request queue while locked, dual-redundancy auto-lock
(chrome.alarms + heartbeat/visibility), touchSession debouncer, idle hooks,
security settings (0/1/5/15/60/never, Lock Now, disconnect all sites),
deliverables VaultController/AutoLockManager/useWalletSession/settings UI.

Current KAT state: extension vault isolated, PBKDF2 600k + AES-GCM,
auto-lock 5 min, sessions 15 min, kat_signPsbt only (signMessage locked).
Fork: apply to extension+desktop+standalone, or extension only.
