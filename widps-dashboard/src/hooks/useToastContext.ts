import { createContext, useContext } from 'react';
import type { ToastType } from './useToast';

export interface ToastContextValue {
  show: (message: string, type?: ToastType, duration?: number) => void;
}

export const ToastContext = createContext<ToastContextValue>({ show: () => {} });

export function useToastContext() {
  return useContext(ToastContext);
}
