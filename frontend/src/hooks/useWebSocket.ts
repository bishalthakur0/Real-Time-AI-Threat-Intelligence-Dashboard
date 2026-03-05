import { useEffect, useRef, useState, useCallback } from 'react';
import { ThreatAlert } from '../types';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000';
const MAX_ALERTS = 200;

export function useWebSocket() {
  const [alerts, setAlerts]       = useState<ThreatAlert[]>([]);
  const [connected, setConnected] = useState(false);
  const [lastAlert, setLastAlert] = useState<ThreatAlert | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectRef = useRef<ReturnType<typeof setTimeout>>();

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    const ws = new WebSocket(`${WS_URL}/ws/threats`);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      console.log('[WS] Connected');
    };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'new_alert') {
          const alert: ThreatAlert = msg.data;
          setLastAlert(alert);
          setAlerts(prev => [alert, ...prev].slice(0, MAX_ALERTS));
        }
      } catch (e) {
        console.error('[WS] parse error', e);
      }
    };

    ws.onclose = () => {
      setConnected(false);
      console.log('[WS] Disconnected — reconnecting in 3s…');
      reconnectRef.current = setTimeout(connect, 3000);
    };

    ws.onerror = () => ws.close();
  }, []);

  useEffect(() => {
    connect();
    return () => {
      clearTimeout(reconnectRef.current);
      wsRef.current?.close();
    };
  }, [connect]);

  return { alerts, connected, lastAlert };
}
