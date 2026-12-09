// Shared version/update-check helpers, consumed by the footer and the Settings
// "Report an Issue" card via the useVersionInfo hook.

/** Shape of GET /api/latest-version. `latest` is null when the update check is
 *  disabled or the provider is unreachable; the URL fields are static config and
 *  are always present. */
export interface LatestVersionInfo {
  latest: string | null;
  provider: string;
  repoUrl: string;
  issuesUrl: string;
  newIssueUrlTemplate: string;
}

/** True when `current` is a lower semver (major.minor.patch) than `latest`. */
export function isOutdated(current: string, latest: string): boolean {
  const c = current.replace(/^v/, '').split('.').map(Number);
  const l = latest.replace(/^v/, '').split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((c[i] || 0) < (l[i] || 0)) return true;
    if ((c[i] || 0) > (l[i] || 0)) return false;
  }
  return false;
}

/** Only a semver release (`2.9.1`, `v2.9.1`) is compared against upstream;
 *  'dev', 'staging*' and image-tag builds ('sha-bba89c11') never are. */
export function isReleaseVersion(version: string): boolean {
  return /^v?\d+\.\d+\.\d+/.test(version);
}

/** How a build's version reads in the UI: `v2.9.1` for a release, the raw tag
 *  otherwise (a staging image is `sha-bba89c11`, never `vsha-bba89c11`). */
export function displayVersion(version: string): string {
  return isReleaseVersion(version) && !version.startsWith('v') ? `v${version}` : version;
}

/** The version AboutLinks shows: in the guest footer only a release
 *  (`v2.9.1`), never a build tag like `sha-594fd6ba`; under Settings → Help &
 *  about whatever the server reports. Null hides the line. */
export function aboutVersion(current: string | null | undefined, where: 'footer' | 'settings'): string | null {
  if (!current) return null;
  if (where === 'footer' && !isReleaseVersion(current)) return null;
  return displayVersion(current);
}

/** Substitute a provider new-issue URL template's {title}/{body} tokens with
 *  URL-encoded values. */
export function buildNewIssueUrl(template: string, title: string, body: string): string {
  return template
    .replace('{title}', encodeURIComponent(title))
    .replace('{body}', encodeURIComponent(body));
}

/** Soft gate for the "Report an Issue" action. An outdated instance must tick the
 *  acknowledgement checkbox before reporting; up-to-date (or undeterminable)
 *  instances report directly. Requires a known new-issue template and a finished
 *  load. */
export function canReportIssue(opts: {
  hasTemplate: boolean;
  loading: boolean;
  outdated: boolean;
  acknowledged: boolean;
}): boolean {
  if (!opts.hasTemplate || opts.loading) return false;
  if (opts.outdated && !opts.acknowledged) return false;
  return true;
}
