import { Server as HttpServer } from 'http';
import { Server, Socket } from 'socket.io';
import jwt from 'jsonwebtoken';
import { env } from './env.js';
import { prisma } from './prisma.js';
import { logger } from '../utils/logger.js';

let io: Server | null = null;

export interface AuthenticatedSocket extends Socket {
  user?: {
    userId: string;
    email: string;
    role: string;
  };
}

export function initSocketServer(httpServer: HttpServer): Server {
  io = new Server(httpServer, {
    cors: {
      origin: (origin, callback) => {
        if (
          !origin ||
          (env.NODE_ENV !== 'production' && (origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1'))) ||
          origin === env.FRONTEND_URL
        ) {
          return callback(null, true);
        }
        return callback(new Error('WebSocket Origin Blocked by CORS Security Policy'));
      },
      credentials: true,
    },
    transports: ['websocket', 'polling'],
  });

  // Authentication Middleware for WebSocket Connections
  io.use(async (socket: AuthenticatedSocket, next) => {
    try {
      const authHeader = socket.handshake.auth?.token || socket.handshake.headers?.authorization;
      if (!authHeader) {
        return next(new Error('Authentication token missing'));
      }

      const token = authHeader.startsWith('Bearer ') ? authHeader.substring(7) : authHeader;
      const decoded = jwt.verify(token, env.JWT_SECRET) as any;

      if (!decoded || !decoded.userId) {
        return next(new Error('Invalid token payload'));
      }

      const dbUser = await prisma.user.findUnique({
        where: { id: decoded.userId },
        select: { id: true, email: true, role: true, isActive: true },
      });

      if (!dbUser || !dbUser.isActive) {
        return next(new Error('Unauthorized WebSocket connection'));
      }

      socket.user = {
        userId: dbUser.id,
        email: dbUser.email,
        role: dbUser.role,
      };

      next();
    } catch (err: any) {
      logger.warn({ error: err.message }, 'Socket.IO authentication failed');
      next(new Error('Unauthorized WebSocket connection'));
    }
  });

  io.on('connection', (socket: AuthenticatedSocket) => {
    const userId = socket.user?.userId;
    if (userId) {
      const userRoom = `user:${userId}`;
      socket.join(userRoom);
      logger.info({ socketId: socket.id, userId, userRoom }, 'Socket.IO client connected and joined private user room');
    }

    socket.on('disconnect', (reason) => {
      logger.info({ socketId: socket.id, userId, reason }, 'Socket.IO client disconnected');
    });
  });

  return io;
}

export function getSocketServer(): Server | null {
  return io;
}

/**
 * Emits a real-time event ONLY to the specific user's private WebSocket room.
 * PREVENTS metadata leakage by never broadcasting private events globally.
 */
export function emitToUser(userId: string, event: string, data: any): void {
  if (!io) {
    logger.debug({ userId, event }, 'Socket.IO server not initialized, skipping emit');
    return;
  }
  const userRoom = `user:${userId}`;
  io.to(userRoom).emit(event, data);
  logger.info({ userId, userRoom, event, stage: data?.stage }, 'Socket.IO private event emitted to user room');
}
