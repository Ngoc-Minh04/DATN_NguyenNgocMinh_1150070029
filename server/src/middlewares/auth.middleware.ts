import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { ENV } from '../config/env.js';
import { dbPool } from '../config/db.js';

export interface AuthenticatedUser {
  id: string;
  email: string;
  role: 'USER' | 'ADMIN' | 'AUDITOR';
  jti?: string;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

// HT.4 [API] Xác thực JWT Token và kiểm tra thu hồi phiên trong user_sessions | dùng cho M1, M5, M6
export async function authenticateJwt(req: Request, res: Response, next: NextFunction): Promise<void> {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ message: 'Thiếu hoặc sai định dạng Authorization Bearer Token.' });
    return;
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, ENV.JWT_SECRET) as AuthenticatedUser;
    if (decoded.jti) {
      const sessionRes = await dbPool.query(
        `SELECT is_revoked FROM user_sessions WHERE jti = $1 LIMIT 1;`,
        [decoded.jti]
      );
      if (sessionRes.rows[0]?.is_revoked) {
        res.status(401).json({ message: 'Phiên đăng nhập đã bị thu hồi. Vui lòng đăng nhập lại.' });
        return;
      }
    }
    req.user = decoded;
    next();
  } catch (error: any) {
    res.status(401).json({ message: 'Token không hợp lệ hoặc đã hết hạn.' });
    return;
  }
}

// HT.4 [API] Kiểm tra phân quyền vai trò RBAC (ADMIN / USER / AUDITOR) | dùng cho M5, M6
export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user || !roles.includes(req.user.role)) {
      res.status(403).json({ message: 'Từ chối truy cập: Bạn không đủ quyền hạn thực hiện thao tác này.' });
      return;
    }
    next();
  };
}
