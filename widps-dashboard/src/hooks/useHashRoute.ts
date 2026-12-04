import { useState, useEffect, useCallback } from 'react';
import { ALL_PAGE_KEYS, type PageKey } from '../config/navigation';

export type RouteKey = 'landing' | PageKey;

const ROUTE_EVENT = 'widps:routechange';

export function getRouteFromUrl(): RouteKey {
  const path = window.location.pathname.replace(/^\//, '').replace(/\/$/, '');
  if (!path || path === 'index.html' || path === 'landing') return 'landing';
  if (ALL_PAGE_KEYS.includes(path as PageKey)) {
    return path as PageKey;
  }
  return 'landing';
}

export function useHashRoute(): [RouteKey, (route: RouteKey) => void] {
  const [route, setRouteState] = useState<RouteKey>(getRouteFromUrl);

  useEffect(() => {
    const handler = () => setRouteState(getRouteFromUrl());
    window.addEventListener('popstate', handler);
    window.addEventListener(ROUTE_EVENT, handler);
    return () => {
      window.removeEventListener('popstate', handler);
      window.removeEventListener(ROUTE_EVENT, handler);
    };
  }, []);

  const navigate = useCallback((key: RouteKey) => {
    const targetPath = key === 'landing' ? '/' : `/${key}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState(null, '', targetPath);
    }
    window.dispatchEvent(new Event(ROUTE_EVENT));
  }, []);

  return [route, navigate];
}
