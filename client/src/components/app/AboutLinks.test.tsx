import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AboutLinks } from './AboutLinks';

const versionInfo = vi.hoisted(() => ({ current: 'sha-594fd6ba' as string | null }));
vi.mock('@/hooks/useVersionInfo', () => ({
  useVersionInfo: () => ({ current: versionInfo.current, outdated: false, repoUrl: 'https://github.com/schaurian/schautrack' }),
}));

describe('AboutLinks', () => {
  it('has no store links while the apps are not public', () => {
    render(<AboutLinks variant="footer" />);
    expect(screen.queryByText(/Google Play/i)).toBeNull();
    expect(screen.queryByText(/App Store/i)).toBeNull();
    expect(document.querySelector('a[href*="play.google.com"]')).toBeNull();
    expect(screen.getByRole('link', { name: 'Source code' })).toBeInTheDocument();
  });

  it('keeps a staging build tag out of the footer', () => {
    versionInfo.current = 'sha-594fd6ba';
    render(<AboutLinks variant="footer" />);
    expect(screen.queryByText(/sha-594fd6ba/)).toBeNull();
  });

  it('shows the build tag under Help & about', () => {
    versionInfo.current = 'sha-594fd6ba';
    render(<AboutLinks variant="settings" />);
    expect(screen.getByText('Version sha-594fd6ba')).toBeInTheDocument();
  });

  it('shows a release version in the footer', () => {
    versionInfo.current = '2.9.1';
    render(<AboutLinks variant="footer" />);
    expect(screen.getByText('Version v2.9.1')).toBeInTheDocument();
  });

  it.each(['footer', 'settings'] as const)('links the project privacy policy in the %s', (variant) => {
    render(<AboutLinks variant={variant} />);
    const link = screen.getByRole('link', { name: 'Privacy policy' });
    expect(link).toHaveAttribute('href', 'https://schautrack.com/privacy');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });
});
