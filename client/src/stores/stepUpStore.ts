import { create } from 'zustand';

export interface StepUpRequest {
  methods: string[];
  totpRequired: boolean;
  // Resolves with the original API call's result once step-up succeeds and the
  // request is retried. The modal awaits this; callers of api() see a normal
  // resolution (or rejection on cancel).
  retry: () => Promise<void>;
  cancel: () => void;
}

interface StepUpState {
  pending: StepUpRequest | null;
  enqueue: (req: StepUpRequest) => void;
  /**
   * Closes the prompt; a request still waiting on it is rejected, never left
   * hanging. Given the prompt the caller acted on, a newer prompt is left open.
   */
  clear: (prompt?: StepUpRequest | null) => void;
}

/**
 * Every request that hits step-up while the prompt is open waits on that one
 * prompt: one step-up elevates the session for all of them, so success retries
 * them all and Cancel rejects them all. (Replacing the first request with the
 * second left the first caller's promise pending forever.)
 *
 * The prompt's object stays the same while requests join it, so the modal's
 * captured `pending` reaches a request that joined after the user pressed
 * Submit, and a half-typed password is not reset. Once retry() has started the
 * prompt is spent: a retried request that needs step-up again opens a new one
 * rather than waiting on the retry that is waiting on it.
 */
interface Prompt {
  request: StepUpRequest;
  waiters: StepUpRequest[];
  spent: boolean;
}

function openPrompt(first: StepUpRequest): Prompt {
  const prompt: Prompt = {
    waiters: [first],
    spent: false,
    request: {
      methods: first.methods,
      totpRequired: first.totpRequired,
      retry: async () => {
        prompt.spent = true;
        // Each retry settles its own caller; none of them throws.
        await Promise.all(prompt.waiters.splice(0).map((w) => w.retry()));
      },
      cancel: () => {
        prompt.spent = true;
        for (const w of prompt.waiters.splice(0)) w.cancel();
      },
    },
  };
  return prompt;
}

let current: Prompt | null = null;

export const useStepUpStore = create<StepUpState>((set) => ({
  pending: null,
  enqueue: (req) => {
    if (current && !current.spent) {
      current.waiters.push(req);
      return;
    }
    current = openPrompt(req);
    set({ pending: current.request });
  },
  clear: (prompt) => {
    // A request that hit step-up while an earlier one was being retried has
    // its own prompt open by now; finishing the earlier one must not close it.
    if (prompt && current && prompt !== current.request) return;
    if (current) {
      const closing = current;
      current = null;
      closing.request.cancel();
    }
    set({ pending: null });
  },
}));
