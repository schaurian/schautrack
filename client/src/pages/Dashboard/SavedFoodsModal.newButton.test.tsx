import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import SavedFoodsModal from './SavedFoodsModal';

vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn().mockResolvedValue({ ok: true, savedFoods: [] }),
  deleteSavedFood: vi.fn(),
  createSavedFood: vi.fn(),
  updateSavedFood: vi.fn(),
}));

// "New" is an add button like the others: a Plus icon at every width, never a
// literal "+" in the label (which doubled up with the icon from sm upwards).
describe('SavedFoodsModal New button', () => {
  it('has a Plus icon shown at every width and no literal plus in its label', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
      </QueryClientProvider>,
    );
    const button = await screen.findByRole('button', { name: 'New' });
    expect(button.textContent).not.toContain('+');
    const icon = button.querySelector('svg');
    expect(icon).not.toBeNull();
    expect(icon!.getAttribute('class') ?? '').not.toMatch(/hidden/);
  });
});

// "New" opens the draft straight into its name field; it used to be an empty
// box with no hint of what to type.
describe('SavedFoodsModal new food draft', () => {
  it('gives the name field a placeholder', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'New' }));
    const name = await screen.findByRole('textbox', { name: 'Name' });
    expect(name).toHaveAttribute('placeholder', 'Name (e.g. porridge)');
  });
});
