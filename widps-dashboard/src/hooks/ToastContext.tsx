import React from 'react';
import { useToast } from './useToast';
import ToastContainer from '../components/common/ToastContainer';
import { ToastContext } from './useToastContext';

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const { toasts, show, dismiss } = useToast();

  return (
    <ToastContext.Provider value={{ show }}>
      {children}
      <ToastContainer toasts={toasts} onDismiss={dismiss} />
    </ToastContext.Provider>
  );
}
