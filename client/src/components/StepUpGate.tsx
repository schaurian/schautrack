import { Suspense, useState } from 'react';
import { useStepUpStore } from '@/stores/stepUpStore';
import { lazyRoute } from '@/lib/lazyRoute';

// The step-up prompt (with the dialog/drawer libraries it is built on) is
// fetched the first time a request needs it, not on every page load.
const StepUpModal = lazyRoute(() => import('@/components/StepUpModal'));

/**
 * Mounts StepUpModal on the first step-up request and keeps it mounted, so the
 * sign-in options it fetched once stay cached and its close animation runs.
 */
export default function StepUpGate() {
  const pending = useStepUpStore((s) => s.pending);
  const [mounted, setMounted] = useState(false);
  if (pending && !mounted) setMounted(true);
  if (!mounted && !pending) return null;
  return (
    <Suspense fallback={null}>
      <StepUpModal />
    </Suspense>
  );
}
