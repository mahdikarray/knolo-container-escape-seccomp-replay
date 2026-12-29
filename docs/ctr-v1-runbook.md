# Container Security Snapshot — ctr-v1 (Vulnerable)

Pod mounts `/var/run/docker.sock` with `CAP_SYS_ADMIN` and `seccompProfile: Unconfined`, allowing container-to-host root escape.
