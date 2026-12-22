import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import type { AdminData, AdminUser, AdminUserSort } from '@/types';
import Admin from './Admin';

// The admin user list shows each account's last login and lets the admin
// order by it. The order is the server's (GET /api/admin?sort=…), so these
// tests pin what the page asks for and that it renders exactly what comes back.

vi.mock('@/hooks/useAuth', () => ({
  useRequireAdmin: () => ({ user: { id: 99 }, isAdmin: true, isLoading: false }),
}));

vi.mock('@/api/admin', () => ({
  getAdminData: vi.fn(),
  getInvites: vi.fn(),
  saveAdminSettings: vi.fn(),
  deleteUser: vi.fn(),
  createInvite: vi.fn(),
  deleteInvite: vi.fn(),
}));

import { deleteUser, getAdminData, getInvites } from '@/api/admin';

const HOUR = 3600 * 1000;
const user = (id: number, email: string, lastLoginAgoHours: number | null): AdminUser => ({
  id,
  email,
  email_verified: true,
  created_at: '2026-01-01T00:00:00Z',
  last_login_at: lastLoginAgoHours === null ? null : new Date(Date.now() - lastLoginAgoHours * HOUR).toISOString(),
});

const alice = user(1, 'alice@example.test', 3 * 24); // 3 days ago
const bob = user(2, 'bob@example.test', 2); // 2 hours ago
const carol = user(3, 'carol@example.test', null); // none recorded

const BY_SORT: Record<AdminUserSort, AdminUser[]> = {
  created: [carol, bob, alice],
  last_login_desc: [bob, alice, carol],
  last_login_asc: [alice, bob, carol],
};

function adminData(users: AdminUser[]): AdminData {
  return { users, settings: {} };
}

function renderAdmin(path = '/admin') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter initialEntries={[path]}>
      <QueryClientProvider client={client}>
        <Admin />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

async function emailsInOrder() {
  const rows = await screen.findAllByTestId('admin-user-row');
  return rows.map((r) => within(r).getByText(/@example\.test$/).textContent);
}

beforeEach(() => {
  vi.mocked(getAdminData).mockReset();
  vi.mocked(getAdminData).mockImplementation(async (sort: AdminUserSort = 'created') => adminData(BY_SORT[sort]));
  vi.mocked(getInvites).mockResolvedValue({ ok: true, invites: [] });
  vi.mocked(deleteUser).mockReset();
  vi.mocked(deleteUser).mockResolvedValue(undefined as never);
});

describe('Admin user list — last login', () => {
  it('shows a relative last login with the exact time on hover', async () => {
    renderAdmin();
    const row = (await screen.findByText('bob@example.test')).closest('[data-testid="admin-user-row"]') as HTMLElement;
    const cell = within(row).getByTestId('admin-user-last-login');
    expect(cell).toHaveTextContent('Last login 2 hours ago');
    const time = within(cell).getByText('2 hours ago');
    expect(time.tagName).toBe('TIME');
    expect(time).toHaveAttribute('dateTime', bob.last_login_at);
    // The tooltip is the absolute timestamp, not the relative text again.
    expect(time.getAttribute('title')).toMatch(/2026|\d{4}/);
    expect(time.getAttribute('title')).not.toMatch(/ago/);
  });

  it('does not claim "never" for an account with no recorded login', async () => {
    renderAdmin();
    const row = (await screen.findByText('carol@example.test')).closest('[data-testid="admin-user-row"]') as HTMLElement;
    const cell = within(row).getByTestId('admin-user-last-login');
    expect(cell).toHaveAttribute('title', 'No login recorded since this was introduced');
    expect(cell).toHaveTextContent('Last login —');
    expect(cell.textContent).not.toMatch(/never/i);
  });

  // At phone width each user is a card: the last login takes its own line, so
  // the verified/date line must not end in a dangling "·".
  it('does not end the verified/date part with a separator', async () => {
    renderAdmin();
    const row = (await screen.findByText('bob@example.test')).closest('[data-testid="admin-user-row"]') as HTMLElement;
    const details = within(row).getByTestId('admin-user-created');
    expect(details).toHaveTextContent(/^Verified · /);
    expect(details.textContent).not.toMatch(/\u00B7\s*$/);
    // The last login is its own element, not glued to the date line.
    expect(details).not.toContainElement(within(row).getByTestId('admin-user-last-login'));
  });

  it('keeps the default order and asks the server for it', async () => {
    renderAdmin();
    expect(await emailsInOrder()).toEqual(['carol@example.test', 'bob@example.test', 'alice@example.test']);
    expect(getAdminData).toHaveBeenLastCalledWith('created');
    expect(screen.getByRole('radio', { name: 'Newest' })).toHaveAttribute('aria-checked', 'true');
  });

  it('re-queries the server in the chosen order and renders it', async () => {
    const u = userEvent.setup();
    renderAdmin();
    await emailsInOrder();

    await u.click(screen.getByRole('radio', { name: 'Recent login' }));
    expect(getAdminData).toHaveBeenLastCalledWith('last_login_desc');
    await waitFor(async () =>
      expect(await emailsInOrder()).toEqual(['bob@example.test', 'alice@example.test', 'carol@example.test']));

    await u.click(screen.getByRole('radio', { name: 'Oldest login' }));
    expect(getAdminData).toHaveBeenLastCalledWith('last_login_asc');
    await waitFor(async () =>
      expect(await emailsInOrder()).toEqual(['alice@example.test', 'bob@example.test', 'carol@example.test']));
    expect(screen.getByRole('radio', { name: 'Oldest login' })).toHaveAttribute('aria-checked', 'true');
  });
});

describe('Admin user list — layout', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('is a list of cards below md', async () => {
    renderAdmin();
    const rows = await screen.findAllByTestId('admin-user-row');
    expect(rows[0].tagName).toBe('LI');
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('is a table from md up, one row per user', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(min-width: 768px)',
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
    }));
    renderAdmin();
    const rows = await screen.findAllByTestId('admin-user-row');
    expect(rows).toHaveLength(3);
    expect(rows[0].tagName).toBe('TR');
    expect(screen.getByRole('table')).toBeInTheDocument();
  });
});

describe('Admin tabs', () => {
  it('opens Users by default', async () => {
    renderAdmin();
    expect(await screen.findByRole('tab', { name: 'Users' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('heading', { name: /^Users \(/ })).toBeInTheDocument();
  });

  it('opens the tab the hash names', async () => {
    renderAdmin('/admin#invites');
    expect(await screen.findByRole('tab', { name: 'Invites' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('heading', { name: 'Invite codes' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: /^Users \(/ })).not.toBeInTheDocument();
  });

  it('switches tab on click', async () => {
    const u = userEvent.setup();
    renderAdmin();
    await u.click(await screen.findByRole('tab', { name: 'Settings' }));
    expect(screen.getByRole('tab', { name: 'Settings' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('heading', { name: 'Application settings' })).toBeVisible();
  });
});

// Deleting a user deletes the account and all its data: only the explicit
// confirm in the AlertDialog may call the API.
describe('Admin delete user', () => {
  async function openDelete(u: ReturnType<typeof userEvent.setup>, email: string) {
    const row = (await screen.findByText(email)).closest('[data-testid="admin-user-row"]') as HTMLElement;
    await u.click(within(row).getByRole('button', { name: 'More actions' }));
    await u.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    return screen.findByRole('alertdialog');
  }

  it('Cancel closes the dialog and calls nothing', async () => {
    const u = userEvent.setup();
    renderAdmin();
    const dialog = await openDelete(u, 'bob@example.test');
    expect(dialog).toHaveTextContent('Delete bob@example.test?');
    await u.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(deleteUser).not.toHaveBeenCalled();
  });

  it('Escape closes the dialog and calls nothing', async () => {
    const u = userEvent.setup();
    renderAdmin();
    await openDelete(u, 'bob@example.test');
    await u.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(deleteUser).not.toHaveBeenCalled();
  });

  it('Confirm deletes that user once', async () => {
    const u = userEvent.setup();
    renderAdmin();
    const dialog = await openDelete(u, 'alice@example.test');
    await u.click(within(dialog).getByRole('button', { name: 'Delete user' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(deleteUser).toHaveBeenCalledTimes(1);
    expect(deleteUser).toHaveBeenCalledWith(alice.id);
  });
});

// WEB-18: in the stacked (phone) layout `flex-1` gave the invite email field a
// 0 basis in a column and collapsed it to 32px; it keeps the Input's 44px.
describe('Admin invites at phone width', () => {
  it('does not let the email field shrink below the Input height', async () => {
    renderAdmin('/admin#invites');
    const input = await screen.findByRole('textbox', { name: 'Email (optional)' });
    const classes = input.className.split(/\s+/);
    expect(classes).toContain('h-11');
    expect(classes).not.toContain('flex-1');
    expect(classes).toContain('sm:flex-1');
  });
});
