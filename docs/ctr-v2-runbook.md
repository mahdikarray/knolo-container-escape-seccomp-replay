# Container Security Snapshot — ctr-v2 (Hardened)

Pod enforces `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilitiesDrop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and removes all hostPath socket mounts.
