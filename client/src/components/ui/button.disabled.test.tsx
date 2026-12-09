import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Button } from './button';
import { LoadingButton } from '@/components/app/LoadingButton';

const classes = (name: string) => screen.getByRole('button', { name }).className.split(/\s+/);

// Disabled is a solid neutral state: the brand colour at half opacity read as
// muddy on the dark base. A loading button is disabled too but keeps its colours.
describe('Button disabled state', () => {
  it('is not the half-opacity brand colour', () => {
    render(<Button disabled>Save</Button>);
    expect(classes('Save')).not.toContain('disabled:opacity-50');
  });

  it('a filled button turns muted with muted text, unless it is busy', () => {
    render(<><Button disabled>Save</Button><Button variant="destructive" disabled>Delete</Button></>);
    for (const name of ['Save', 'Delete']) {
      expect(classes(name)).toContain('not-aria-busy:disabled:bg-muted');
      expect(classes(name)).toContain('not-aria-busy:disabled:text-muted-foreground');
    }
  });

  it('outline, ghost and link keep their surface and mute the text', () => {
    render(<><Button variant="outline" disabled>A</Button><Button variant="ghost" disabled>B</Button><Button variant="link" disabled>C</Button></>);
    for (const name of ['A', 'B', 'C']) {
      expect(classes(name)).toContain('not-aria-busy:disabled:text-muted-foreground');
      expect(classes(name)).not.toContain('not-aria-busy:disabled:bg-muted');
    }
  });

  it('a loading button is marked busy, so it keeps the primary colours', () => {
    render(<LoadingButton loading>Saving</LoadingButton>);
    const b = screen.getByRole('button', { name: 'Saving' });
    expect(b).toBeDisabled();
    expect(b).toHaveAttribute('aria-busy', 'true');
  });
});
