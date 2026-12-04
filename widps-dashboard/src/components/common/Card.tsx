import { motion } from 'framer-motion';
import type { ReactNode } from 'react';

interface CardProps {
  children: ReactNode;
  className?: string;
  delay?: number;
  hover?: boolean;
}

/** Base glassmorphic cyber-ops surface used across the dashboard. */
export default function Card({ children, className = '', delay = 0, hover = true }: CardProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, delay: Math.min(delay, 0.1) }}
      className={`cyber-glass rounded-xl ${
        hover ? 'transition-all duration-200 hover:border-sky-400/35 hover:bg-[var(--color-card-hover)]' : ''
      } ${className}`}
    >
      {children}
    </motion.div>
  );
}
