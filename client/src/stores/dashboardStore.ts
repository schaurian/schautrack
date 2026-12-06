import { create } from 'zustand';
import { persist, createJSONStorage } from 'zustand/middleware';

// The selected day and viewed user live in the URL (useDashboardParams); this
// store only keeps the history range, which persists across visits.
interface DashboardState {
  rangePreset: number | null;
  rangeStart: string;
  rangeEnd: string;
  setRange: (preset: number | null, start: string, end: string) => void;
  reset: () => void;
}

const initialState = (): Pick<DashboardState, 'rangePreset' | 'rangeStart' | 'rangeEnd'> => ({
  rangePreset: 14,
  rangeStart: '',
  rangeEnd: '',
});

export const useDashboardStore = create<DashboardState>()(
  persist(
    (set) => ({
      ...initialState(),
      setRange: (preset, start, end) => set({ rangePreset: preset, rangeStart: start, rangeEnd: end }),
      // Called on logout / session expiry so one account's range does not
      // carry into the next login in the same tab. Clears the persisted copy too.
      reset: () => set(initialState()),
    }),
    {
      name: 'schautrack.dashboard',
      storage: createJSONStorage(() => localStorage),
      partialize: (state) => ({
        rangePreset: state.rangePreset,
        rangeStart: state.rangeStart,
        rangeEnd: state.rangeEnd,
      }),
    },
  ),
);
