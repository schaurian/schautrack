import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import Landing from './Landing';

describe('Landing Play Store link', () => {
  it('is a text button link to the store, not the colour badge image', () => {
    const { container } = render(
      <MemoryRouter>
        <Landing />
      </MemoryRouter>,
    );

    const link = screen.getByRole('link', { name: 'Get it on Google Play' });
    expect(link).toHaveAttribute('href', 'https://play.google.com/store/apps/details?id=to.schauer.schautrack');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('data-variant', 'outline');
    // The colour PNG badge is gone: no <img> on the page points at it.
    expect(screen.queryByRole('img', { name: 'Get it on Google Play' })).not.toBeInTheDocument();
    expect(container.querySelector('img[src*="google-play-badge"]')).toBeNull();
  });

  it('renders Get started solid and View source outline', () => {
    render(
      <MemoryRouter>
        <Landing />
      </MemoryRouter>,
    );

    const getStarted = screen.getByRole('link', { name: 'Get Started' });
    expect(getStarted).toHaveAttribute('href', '/register');
    expect(getStarted).toHaveAttribute('data-variant', 'default');
    expect(screen.getByRole('link', { name: 'View Source' })).toHaveAttribute('data-variant', 'outline');
  });
});
