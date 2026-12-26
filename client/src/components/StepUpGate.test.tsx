import { act, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { useStepUpStore, type StepUpRequest } from '@/stores/stepUpStore';
import StepUpGate from './StepUpGate';

// The step-up prompt is loaded on the first request that needs it, not with
// the app, and then stays mounted.
const modal = vi.hoisted(() => ({ imported: false, mounts: 0 }));
vi.mock('@/components/StepUpModal', () => {
  modal.imported = true;
  return {
    default: function StepUpModalStub() {
      const pending = useStepUpStore((s) => s.pending);
      useEffect(() => {
        modal.mounts++;
      }, []);
      return <p>{pending ? 'step-up open' : 'step-up closed'}</p>;
    },
  };
});

const request = (): StepUpRequest => ({ methods: ['password'], totpRequired: false, retry: () => Promise.resolve(), cancel: () => {} });

describe('StepUpGate', () => {
  it('loads nothing until a request needs step-up, then mounts the prompt once and keeps it', async () => {
    render(<StepUpGate />);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.queryByText(/step-up/)).toBeNull();
    expect(modal.imported).toBe(false);

    act(() => useStepUpStore.getState().enqueue(request()));
    expect(await screen.findByText('step-up open')).toBeInTheDocument();

    act(() => useStepUpStore.getState().clear());
    expect(screen.getByText('step-up closed')).toBeInTheDocument();
    act(() => useStepUpStore.getState().enqueue(request()));
    expect(await screen.findByText('step-up open')).toBeInTheDocument();
    expect(modal.mounts).toBe(1);
  });
});
