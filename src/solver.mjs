export function evaluateContainerEscape(snapshot) {
  if (!snapshot || snapshot.complete !== true || !snapshot.pod || typeof snapshot.pod.seccompProfile !== 'string') {
    return { status: 'ABSTAIN', reason: 'Incomplete container security snapshot; refusing to guess.' };
  }
  const p = snapshot.pod;
  const witness = [];
  if (Array.isArray(p.hostPathMounts) && p.hostPathMounts.includes('/var/run/docker.sock')) {
    witness.push({ hop: 'host-docker-socket-mount', path: '/var/run/docker.sock' });
  }
  if (Array.isArray(p.capabilitiesAdd) && p.capabilitiesAdd.includes('CAP_SYS_ADMIN') && p.seccompProfile === 'Unconfined') {
    witness.push({ hop: 'cap-sys-admin-unconfined-escape', capability: 'CAP_SYS_ADMIN', seccompProfile: p.seccompProfile });
  }
  if (witness.length > 0) {
    return { status: 'ESCAPE_FOUND', witness, appServeAllowed: Boolean(p.servesHttp) };
  }
  return { status: 'CONTAINED', appServeAllowed: Boolean(p.servesHttp) };
}
