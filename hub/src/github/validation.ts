export class GitHubValidationError extends Error {
  public readonly code = 'GITHUB_VALIDATION_ERROR';

  constructor(message: string) {
    super(message);
    this.name = 'GitHubValidationError';
  }
}

const SAFE_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const SAFE_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const SAFE_TAG_RE = /^[A-Za-z0-9._/+@-]{1,128}$/;

/**
 * Strictly validates a GitHub organization/owner or repo name segment.
 * Prevents path traversal (`..`, `/`, `\`), CRLF injection, and invalid characters.
 */
export function assertSafeGitHubSegment(value: string, kind: 'owner' | 'repo'): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes('..') || /[/\\\r\n\0]/.test(trimmed)) {
    throw new GitHubValidationError(`Invalid GitHub ${kind} segment.`);
  }
  if (kind === 'owner' && !SAFE_OWNER_RE.test(trimmed)) {
    throw new GitHubValidationError(`Invalid GitHub owner slug "${trimmed.slice(0, 32)}".`);
  }
  if (kind === 'repo' && (!SAFE_REPO_RE.test(trimmed) || trimmed === '.' || trimmed === '..')) {
    throw new GitHubValidationError(`Invalid GitHub repository name "${trimmed.slice(0, 32)}".`);
  }
  return trimmed;
}

export function parseRepoFullName(fullName: string): { owner: string; repo: string; fullName: string } {
  const trimmed = fullName.trim();
  const parts = trimmed.split('/');
  if (parts.length !== 2) {
    throw new GitHubValidationError('Repository must be formatted as "owner/repo".');
  }
  const owner = assertSafeGitHubSegment(parts[0]!, 'owner');
  const repo = assertSafeGitHubSegment(parts[1]!, 'repo');
  return { owner, repo, fullName: `${owner}/${repo}` };
}

export function assertSafeReleaseTag(tag: string): string {
  const trimmed = tag.trim();
  if (!trimmed || trimmed.includes('..') || /[\r\n\0\\]/.test(trimmed) || !SAFE_TAG_RE.test(trimmed)) {
    throw new GitHubValidationError('Invalid release tag format.');
  }
  return trimmed;
}
