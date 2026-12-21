import http from 'node:http';
import { Server as SocketIOServer } from 'socket.io';
import jwt from 'jsonwebtoken';
import { app } from './app.js';
import { ENV } from './config/env.js';
import { testDbConnection } from './config/db.js';
import { testRedisConnection } from './config/redis.js';

const httpServer = http.createServer(app);

// Cấu hình Socket.io cho liên lạc tin nhắn thời gian thực
export const io = new SocketIOServer(httpServer, {
  cors: {
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',') : ['http://localhost:5173'],
    methods: ['GET', 'POST'],
    credentials: true,
  },
});

// Middleware xác thực JWT cho kết nối WebSocket
io.use((socket, next) => {
  const token = socket.handshake.auth?.token as string | undefined;
  if (!token) {
    return next(new Error('Thiếu JWT token xác thực kết nối.'));
  }
  try {
    const decoded = jwt.verify(token, ENV.JWT_SECRET) as { id: string; email: string; role: string };
    socket.data.user = decoded;
    next();
  } catch {
    next(new Error('Token WebSocket không hợp lệ hoặc đã hết hạn.'));
  }
});

io.on('connection', (socket) => {
  const authUserId = socket.data.user?.id as string | undefined;
  if (authUserId) {
    socket.join(authUserId);
  }

  // Chỉ cho phép tham gia đúng room của chính user đã xác thực
  socket.on('join_user_room', (userId: string) => {
    if (authUserId && userId === authUserId) {
      socket.join(authUserId);
    }
  });

  socket.on('disconnect', () => {
    console.log(`[Socket.io] Client ngắt kết nối: ${socket.id}`);
  });
});

async function bootstrap() {
  console.log('--- KHỞI ĐỘNG HỆ THỐNG BẢO MẬT VÀ TRAO ĐỔI THÔNG TIN NỘI BỘ ---');
  
  // 1. Kiểm tra kết nối CSDL PostgreSQL
  await testDbConnection();

  // 2. Kiểm tra kết nối Redis
  await testRedisConnection();

  // 3. Khởi động HTTP & WebSocket Server
  httpServer.listen(ENV.PORT, () => {
    console.log(`[Server Ready] Máy chủ đang lắng nghe tại: http://localhost:${ENV.PORT}`);
    console.log(`[API Base] http://localhost:${ENV.PORT}/api/v1/health`);
  });
}

bootstrap().catch((err) => {
  console.error('[Bootstrap Error] Không thể khởi động máy chủ:', err);
  process.exit(1);
});
