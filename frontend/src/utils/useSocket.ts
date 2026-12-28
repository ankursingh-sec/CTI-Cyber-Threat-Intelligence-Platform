import { useEffect, useRef } from 'react';
import { io, Socket } from 'socket.io-client';

const SOCKET_URL = import.meta.env.VITE_API_URL || import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

export function useSocket(
  onProgress?: (data: any) => void,
  onCompleted?: (data: any) => void,
  onFailed?: (data: any) => void
) {
  const socketRef = useRef<Socket | null>(null);

  // Keep latest callbacks in refs to avoid socket disconnect/reconnect cycles on component re-renders
  const onProgressRef = useRef(onProgress);
  const onCompletedRef = useRef(onCompleted);
  const onFailedRef = useRef(onFailed);

  useEffect(() => {
    onProgressRef.current = onProgress;
    onCompletedRef.current = onCompleted;
    onFailedRef.current = onFailed;
  }, [onProgress, onCompleted, onFailed]);

  useEffect(() => {
    const token = localStorage.getItem('cti_auth_token');
    if (!token) return;

    const socket = io(SOCKET_URL, {
      auth: { token },
      transports: ['polling', 'websocket'],
      reconnectionAttempts: 5,
      reconnectionDelay: 1000,
    });

    socketRef.current = socket;

    const handleProgress = (data: any) => onProgressRef.current?.(data);
    const handleCompleted = (data: any) => onCompletedRef.current?.(data);
    const handleFailed = (data: any) => onFailedRef.current?.(data);

    socket.on('connect', () => {
      console.log('Socket.IO connected to backend server:', socket.id);
    });

    socket.on('analysis:progress', handleProgress);
    socket.on('analysis:completed', handleCompleted);
    socket.on('analysis:failed', handleFailed);

    return () => {
      socket.off('analysis:progress', handleProgress);
      socket.off('analysis:completed', handleCompleted);
      socket.off('analysis:failed', handleFailed);
      socket.disconnect();
    };
  }, []);

  return socketRef.current;
}

