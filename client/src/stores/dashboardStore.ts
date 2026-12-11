import { create } from 'zustand';

// The selected day and viewed user live in the URL (useDashboardParams); this
// store only keeps which week the Timeline shows. It is not persisted: the
// dashboard opens on this week, and the week moves with the selected day.
interface DashboardState {
  /** 0 = this week, -1 = last week, … (never positive). */
  weekOffset: number;
  setWeekOffset: (offset: number) => void;
  reset: () => void;
}

// The range presets this store used to persist (rangePreset 14, …) would
// otherwise sit in localStorage forever.
try {
  localStorage.removeItem('schautrack.dashboard');
} catch {
  // Storage blocked (private mode, sandboxed frame): nothing to clean up.
}

export const useDashboardStore = create<DashboardState>()((set) => ({
  weekOffset: 0,
  setWeekOffset: (offset) => set({ weekOffset: Math.min(0, Math.trunc(offset)) }),
  // Called on logout / session expiry so one account's week does not carry
  // into the next login in the same tab.
  reset: () => set({ weekOffset: 0 }),
}));
