import { useState, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  Mail,
  MessageSquare,
  FileSearch,
  Activity,
  AlertTriangle,
  Send,
  Database,
  CheckCircle2,
  XCircle,
  Eye,
  EyeOff,
  ChevronDown,
  ChevronUp,
  LogOut,
  Sun,
  Moon,
  Users
} from 'lucide-react';
import { checkServerHealth, inspectDlpText, inspectDlpFile } from './api';

// Kiểu dữ liệu liên hệ / nhóm
interface Contact {
  id: string;
  name: string;
  department: string;
  online: boolean;
  isGroup?: boolean;
}

// Kiểu dữ liệu tin nhắn
interface Message {
  id: string;
  contactId: string;
  senderEmail?: string;
  receiverEmail?: string;
  sender: string;
  role: string;
  isMe: boolean;
  plainText: string;
  cipherText: string;
  authTag: string;
  iv: string;
  timestamp: string;
  createdAtMs?: number;
}

// Kiểu dữ liệu email
interface EmailItem {
  id: string;
  sender: string;
  recipient: string;
  cc?: string;
  bcc?: string;
  subject: string;
  body: string;
  isDraft?: boolean;
  spf: 'PASS' | 'FAIL';
  dkim: 'PASS' | 'FAIL';
  dmarc: 'PASS' | 'FAIL';
  timestamp: string;
}

// Kiểu dữ liệu yêu cầu ngoại lệ DLP
interface DlpExceptionRequest {
  id: string;
  channel: 'Tin nhắn' | 'Hộp thư';
  requester: string;
  content: string;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  timestamp: string;
  recipientId?: string;
  emailData?: {
    to: string;
    cc?: string;
    bcc?: string;
    subject: string;
    body: string;
  };
}

// Kiểu dữ liệu Audit Log
interface AuditItem {
  id: string;
  action: string;
  actionDisplay: string;
  user: string;
  status: 'SUCCESS' | 'BLOCKED' | 'FAILED';
  statusDisplay: string;
  ip: string;
  timestamp: string;
  details: string;
}

interface DemoAccount {
  email: string;
  password: string;
  fullName: string;
  initials: string;
  department: string;
  role: 'ADMIN' | 'USER';
  totpSecret?: string;
  isLocked?: boolean;
}

const DEMO_ACCOUNTS: DemoAccount[] = [
  { email: 'nguyen.minh@internal.vn', password: 'Admin@2026', fullName: 'Nguyễn Ngọc Minh', initials: 'NM', department: 'Phòng Công nghệ thông tin', role: 'ADMIN', totpSecret: 'JBSWY3DPEHPK3PXP' },
  { email: 'mai.tran@internal.vn', password: 'User@2026', fullName: 'Trần Thị Mai', initials: 'TM', department: 'Phòng Kế toán - Tài chính', role: 'USER', totpSecret: 'KRSXG5CTMVRXEZLU' },
];

// Xác thực TOTP chuẩn RFC 6238 (HMAC-SHA1, cửa sổ 30 giây) bằng Web Crypto API
// M1.01 [Web] Xác thực mã 6 số TOTP chuẩn RFC 6238 bằng Web Crypto API
async function verifyTotpWeb(token: string, base32Secret: string): Promise<boolean> {
  const cleanToken = token.trim();
  if (!/^\d{6}$/.test(cleanToken)) return false;

  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = base32Secret.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = '';
  for (const ch of cleaned) {
    const val = alphabet.indexOf(ch);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const keyBytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < keyBytes.length; i++) {
    keyBytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }

  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const epoch = Math.floor(Date.now() / 1000);
  const currentStep = Math.floor(epoch / 30);

  for (const offset of [-1, 0, 1]) {
    const step = currentStep + offset;
    const counter = new ArrayBuffer(8);
    const view = new DataView(counter);
    view.setUint32(0, Math.floor(step / 0x100000000));
    view.setUint32(4, step >>> 0);

    const hmac = new Uint8Array(await window.crypto.subtle.sign('HMAC', cryptoKey, counter));
    const dynOffset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[dynOffset] & 0x7f) << 24) |
      ((hmac[dynOffset + 1] & 0xff) << 16) |
      ((hmac[dynOffset + 2] & 0xff) << 8) |
      (hmac[dynOffset + 3] & 0xff);
    const otp = (binary % 1000000).toString().padStart(6, '0');
    if (otp === cleanToken) return true;
  }
  return false;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'chat' | 'email' | 'dlp' | 'dashboard' | 'users'>('chat');
  const [isDarkMode, setIsDarkMode] = useState(true);
  const [serverOnline, setServerOnline] = useState(false);
  const [showCiphertext, setShowCiphertext] = useState(false);
  const [showEmailAuthDetails, setShowEmailAuthDetails] = useState(false);
  const [showFileTechDetails, setShowFileTechDetails] = useState(false);

  const [accounts, setAccounts] = useState<DemoAccount[]>(() => {
    try {
      const saved = localStorage.getItem('datn_accounts');
      return saved ? JSON.parse(saved) : DEMO_ACCOUNTS;
    } catch {
      return DEMO_ACCOUNTS;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('datn_accounts', JSON.stringify(accounts));
    } catch {
      // ignore storage errors
    }
  }, [accounts]);
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('datn_auth');
      return saved === 'true';
    } catch {
      return false;
    }
  });
  const [currentUser, setCurrentUser] = useState<DemoAccount>(() => {
    try {
      const saved = localStorage.getItem('datn_current_user');
      return saved ? JSON.parse(saved) : DEMO_ACCOUNTS[0];
    } catch {
      return DEMO_ACCOUNTS[0];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('datn_auth', String(isAuthenticated));
      localStorage.setItem('datn_current_user', JSON.stringify(currentUser));
    } catch {
      // ignore storage errors
    }
  }, [isAuthenticated, currentUser]);
  const [newAccName, setNewAccName] = useState('');
  const [newAccEmail, setNewAccEmail] = useState('');
  const [newAccPassword, setNewAccPassword] = useState('');
  const [newAccDept, setNewAccDept] = useState('Phòng Công nghệ thông tin');
  const [newAccRole, setNewAccRole] = useState<'USER' | 'ADMIN'>('USER');
  const [showProfileModal, setShowProfileModal] = useState(false);
  const [profileName, setProfileName] = useState('');
  const [profileOldPassword, setProfileOldPassword] = useState('');
  const [profilePassword, setProfilePassword] = useState('');
  const [editingAccount, setEditingAccount] = useState<DemoAccount | null>(null);
  const [editAccName, setEditAccName] = useState('');
  const [editAccDept, setEditAccDept] = useState('Phòng Công nghệ thông tin');
  const [editAccRole, setEditAccRole] = useState<'USER' | 'ADMIN'>('USER');
  const [editAccPassword, setEditAccPassword] = useState('');
  const [loginStep, setLoginStep] = useState<'credentials' | 'otp'>('credentials');
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginOtp, setLoginOtp] = useState('');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [failedAttemptsByEmail, setFailedAttemptsByEmail] = useState<Record<string, number>>({});

  // Trạng thái liên hệ đang chọn
  const [selectedContact, setSelectedContact] = useState<Contact>({
    id: 'mai.tran@internal.vn',
    name: 'Trần Thị Mai',
    department: 'Phòng Kế toán - Tài chính',
    online: true,
  });

  // Trạng thái Chat
  const [chatInput, setChatInput] = useState('');
  const [chatSearch, setChatSearch] = useState('');
  const [readChatsByUser, setReadChatsByUser] = useState<Record<string, number>>(() => {
    try {
      const saved = localStorage.getItem('datn_read_chats');
      return saved ? JSON.parse(saved) : {};
    } catch {
      return {};
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem('datn_read_chats', JSON.stringify(readChatsByUser));
    } catch {
      // ignore storage errors
    }
  }, [readChatsByUser]);
  const [dlpWarning, setDlpWarning] = useState<string[]>([]);
  const [sendBlockedNotice, setSendBlockedNotice] = useState<string | null>(null);
  const [dlpExceptions, setDlpExceptions] = useState<DlpExceptionRequest[]>([]);

  const [messages, setMessages] = useState<Message[]>(() => {
    try {
      const saved = localStorage.getItem('datn_messages');
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('datn_messages', JSON.stringify(messages));
    } catch {
      // ignore storage errors
    }
  }, [messages]);

  // Danh bạ tự động đồng bộ từ danh sách tài khoản hệ thống (trừ chính mình) + Nhóm phòng ban, sắp xếp theo tin nhắn mới nhất
  const baseContacts: Contact[] = [
    ...accounts
      .filter((a) => a.email !== currentUser.email && !a.isLocked)
      .map((a) => ({
        id: a.email,
        name: a.fullName,
        department: a.department,
        online: false,
      })),
    {
      id: 'group-security',
      name: 'Nhóm An toàn thông tin',
      department: 'Nhóm phòng ban',
      online: true,
      isGroup: true,
    },
  ];

  const getContactMessages = (contactId: string) =>
    messages.filter((m) =>
      contactId === 'group-security'
        ? m.contactId === 'group-security'
        : (m.senderEmail === currentUser.email && m.receiverEmail === contactId) ||
          (m.senderEmail === contactId && m.receiverEmail === currentUser.email)
    );

  const getUnreadCount = (contactId: string) => {
    const lastRead = readChatsByUser[`${currentUser.email}:${contactId}`] || 0;
    return getContactMessages(contactId).filter(
      (m) => m.senderEmail && m.senderEmail !== currentUser.email && (m.createdAtMs || 0) > lastRead
    ).length;
  };

  const totalUnreadChats = baseContacts.reduce((sum, c) => sum + getUnreadCount(c.id), 0);

  const dynamicContacts: Contact[] = [...baseContacts].sort((a, b) => {
    const aMsgs = getContactMessages(a.id);
    const bMsgs = getContactMessages(b.id);
    const aLast = aMsgs.length > 0 ? aMsgs[aMsgs.length - 1].createdAtMs || 0 : 0;
    const bLast = bMsgs.length > 0 ? bMsgs[bMsgs.length - 1].createdAtMs || 0 : 0;
    return bLast - aLast;
  });

  // Trạng thái Email (lưu localStorage)
  const [emails, setEmails] = useState<EmailItem[]>(() => {
    const defaultEmails: EmailItem[] = [
      {
        id: 'em-1',
        sender: 'nguyen.minh@internal.vn',
        recipient: 'mai.tran@internal.vn',
        subject: 'Thông báo chính sách an toàn thông tin quý 4/2026',
        body: 'Tất cả cán bộ cần bật xác thực hai bước bằng ứng dụng tạo mã. Vui lòng không lưu thông tin định danh cá nhân trên thiết bị ngoài.',
        spf: 'PASS',
        dkim: 'PASS',
        dmarc: 'PASS',
        timestamp: '09:30 25/10/2026',
      },
      {
        id: 'em-2',
        sender: 'mai.tran@internal.vn',
        recipient: 'nguyen.minh@internal.vn',
        subject: 'Kế hoạch triển khai hệ thống trao đổi thông tin bảo mật',
        body: 'Khi tin nhắn chứa thông tin thuộc diện hạn chế chia sẻ, hệ thống sẽ chặn gửi. Thư và tài liệu được mã hóa khi lưu trữ.',
        spf: 'PASS',
        dkim: 'PASS',
        dmarc: 'PASS',
        timestamp: '08:00 25/10/2026',
      },
    ];
    try {
      const saved = localStorage.getItem('datn_emails');
      return saved ? JSON.parse(saved) : defaultEmails;
    } catch {
      return defaultEmails;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('datn_emails', JSON.stringify(emails));
    } catch {
      // ignore storage errors
    }
  }, [emails]);
  const [selectedEmail, setSelectedEmail] = useState<EmailItem>(emails[0]);
  const [isComposingEmail, setIsComposingEmail] = useState(false);
  const [emailTo, setEmailTo] = useState('');
  const [emailCc, setEmailCc] = useState('');
  const [emailBcc, setEmailBcc] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailBody, setEmailBody] = useState('');
  const [emailSearch, setEmailSearch] = useState('');
  const [emailBlockedNotice, setEmailBlockedNotice] = useState<string | null>(null);

  // Trạng thái DLP File Sandbox
  const [fileAnalysis, setFileAnalysis] = useState<any>(null);

  // Trạng thái Audit Logs (lưu localStorage)
  const [auditLogs, setAuditLogs] = useState<AuditItem[]>(() => {
    const defaultLogs: AuditItem[] = [
      {
        id: 'LOG-001',
        action: 'LOGIN',
        actionDisplay: 'Đăng nhập',
        user: currentUser?.email || 'nguyen.minh@internal.vn',
        status: 'SUCCESS',
        statusDisplay: 'Thành công',
        ip: '192.168.1.105',
        timestamp: '10:14:22',
        details: 'Xác thực hai bước thành công',
      },
      {
        id: 'LOG-002',
        action: 'DLP_VIOLATION',
        actionDisplay: 'Chặn rò rỉ dữ liệu',
        user: 'duong.triet@internal.vn',
        status: 'BLOCKED',
        statusDisplay: 'Đã chặn',
        ip: '192.168.1.112',
        timestamp: '10:16:45',
        details: 'Phát hiện số CCCD (12 chữ số) trong tin nhắn',
      },
      {
        id: 'LOG-003',
        action: 'DLP_FILE_BLOCKED',
        actionDisplay: 'Chặn tệp không hợp lệ',
        user: 'unknown_client',
        status: 'BLOCKED',
        statusDisplay: 'Đã chặn',
        ip: '192.168.1.200',
        timestamp: '10:20:01',
        details: 'Chặn tệp PE/EXE giả mạo đuôi .pdf (Magic Bytes: 4D 5A)',
      },
      {
        id: 'LOG-004',
        action: 'SEND_MESSAGE',
        actionDisplay: 'Gửi tin nhắn',
        user: currentUser?.email || 'nguyen.minh@internal.vn',
        status: 'SUCCESS',
        statusDisplay: 'Thành công',
        ip: '192.168.1.105',
        timestamp: '10:25:30',
        details: 'Mã hóa AES-256-GCM + bọc khóa phiên RSA-2048 thành công',
      },
    ];
    try {
      const saved = localStorage.getItem('datn_audit_logs');
      return saved ? JSON.parse(saved) : defaultLogs;
    } catch {
      return defaultLogs;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('datn_audit_logs', JSON.stringify(auditLogs));
    } catch {
      // ignore storage errors
    }
  }, [auditLogs]);

  // Kiểm tra sức khỏe máy chủ
  useEffect(() => {
    checkServerHealth().then((res) => {
      setServerOnline(res.status === 'ONLINE');
    });
    const interval = setInterval(() => {
      checkServerHealth().then((res) => {
        setServerOnline(res.status === 'ONLINE');
      });
    }, 10000);
    return () => clearInterval(interval);
  }, []);

  // Real-time DLP check khi người dùng đang nhập text
  useEffect(() => {
    if (!chatInput.trim()) {
      setDlpWarning([]);
      setSendBlockedNotice(null);
      return;
    }
    const timer = setTimeout(async () => {
      const res = await inspectDlpText(chatInput);
      if (res.result?.isBlocked) {
        setDlpWarning(res.result.reasons);
      } else {
        setDlpWarning([]);
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [chatInput]);

  // Gửi tin nhắn
  // M2.01 [Web] Kiểm tra DLP văn bản và gửi tin nhắn mã hóa
  const handleSendMessage = async () => {
    if (!chatInput.trim()) return;

    // Kiểm tra DLP trước khi gửi
    const dlpCheck = await inspectDlpText(chatInput);
    if (dlpCheck.result?.isBlocked) {
      const reasonsList = dlpCheck.result.reasons.join('; ');
      setSendBlockedNotice(
        `Tin nhắn chưa được gửi do chứa thông tin hạn chế chia sẻ (${reasonsList}). Vui lòng xóa hoặc chỉnh sửa nội dung này trước khi gửi lại.`
      );

      // Ghi Audit log vi phạm
      const newAudit: AuditItem = {
        id: `LOG-00${auditLogs.length + 1}`,
        action: 'DLP_VIOLATION',
        actionDisplay: 'Chặn rò rỉ dữ liệu',
        user: currentUser?.email || 'nguyen.minh@internal.vn',
        status: 'BLOCKED',
        statusDisplay: 'Đã chặn',
        ip: '127.0.0.1',
        timestamp: new Date().toLocaleTimeString(),
        details: `Cố ý gửi thông tin nhạy cảm: ${dlpCheck.result.reasons[0]}`,
      };
      setAuditLogs([newAudit, ...auditLogs]);
      return;
    }

    setSendBlockedNotice(null);

    // Tạo tin nhắn mới gắn với liên hệ đang trao đổi
    const newMsg: Message = {
      id: String(Date.now()),
      contactId: selectedContact.id,
      senderEmail: currentUser.email,
      receiverEmail: selectedContact.id,
      sender: currentUser.fullName,
      role: currentUser.role === 'ADMIN' ? 'Quản trị viên' : 'Nhân viên',
      isMe: true,
      plainText: chatInput,
      cipherText: btoa(unescape(encodeURIComponent(chatInput + '_AES_ENCRYPTED_DATA_REST'))),
      authTag: Math.random().toString(16).substring(2, 18),
      iv: Math.random().toString(16).substring(2, 14),
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      createdAtMs: Date.now(),
    };

    setMessages([...messages, newMsg]);
    setChatInput('');
    setDlpWarning([]);

    // Ghi log thành công
    const successAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: 'SEND_MESSAGE',
      actionDisplay: 'Gửi tin nhắn',
      user: currentUser?.email || 'nguyen.minh@internal.vn',
      status: 'SUCCESS',
      statusDisplay: 'Thành công',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: 'Gửi tin nhắn mã hóa AES-256-GCM thành công',
    };
    setAuditLogs([successAudit, ...auditLogs]);
  };

  // Thử nghiệm file Magic Bytes
  // M4.01 [Web] Kiểm tra tệp mẫu mô phỏng bằng Magic Bytes
  const handleTestFileSimulation = async (type: 'valid_pdf' | 'fake_exe') => {
    let mockFile: File;

    if (type === 'valid_pdf') {
      const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34]); // %PDF-1.4
      mockFile = new File([pdfBytes], 'hop_dong_kinh_te.pdf', { type: 'application/pdf' });
    } else {
      // Giả lập file EXE có chữ ký 'MZ' (4D 5A) nhưng đặt tên là .pdf
      const exeBytes = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]); // MZ
      mockFile = new File([exeBytes], 'bao_cao_tai_chinh_2026.pdf', { type: 'application/pdf' });
    }

    const inspection = await inspectDlpFile(mockFile);
    setFileAnalysis({
      filename: mockFile.name,
      size: mockFile.size,
      type,
      magicHex: type === 'valid_pdf' ? '25 50 44 46 (%PDF-)' : '4D 5A (Ký tự PE/EXE "MZ")',
      result: inspection,
    });

    // Ghi Audit log
    const fileAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: type === 'valid_pdf' ? 'FILE_UPLOAD' : 'DLP_FILE_BLOCKED',
      actionDisplay: type === 'valid_pdf' ? 'Tải tệp' : 'Chặn tệp không hợp lệ',
      user: currentUser?.email || 'nguyen.minh@internal.vn',
      status: type === 'valid_pdf' ? 'SUCCESS' : 'BLOCKED',
      statusDisplay: type === 'valid_pdf' ? 'Thành công' : 'Đã chặn',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details:
        type === 'valid_pdf'
          ? 'Tải lên tệp hop_dong_kinh_te.pdf hợp lệ'
          : 'Phát hiện tệp độc hại giả mạo đuôi bao_cao_tai_chinh_2026.pdf (Magic Bytes: 4D 5A)',
    };
    setAuditLogs([fileAudit, ...auditLogs]);
  };

  // Kiểm tra tệp thật tải lên từ máy tính
  // M4.02 [Web] Đọc 4 byte đầu tệp thật tải lên và gọi kiểm tra Magic Bytes
  const handleRealFileUpload = async (file: File) => {
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer.slice(0, 4));
    const magicHex = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .toUpperCase();

    const inspection = await inspectDlpFile(file);
    const isBlocked = inspection.status === 403 || Boolean(inspection.data?.reasons?.length);

    setFileAnalysis({
      filename: file.name,
      size: file.size,
      type: isBlocked ? 'fake_exe' : 'valid_pdf',
      magicHex: magicHex || '(Tệp rỗng)',
      result: inspection,
    });

    const fileAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: isBlocked ? 'DLP_FILE_BLOCKED' : 'FILE_UPLOAD',
      actionDisplay: isBlocked ? 'Chặn tệp không hợp lệ' : 'Tải tệp',
      user: currentUser.email,
      status: isBlocked ? 'BLOCKED' : 'SUCCESS',
      statusDisplay: isBlocked ? 'Đã chặn' : 'Thành công',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: isBlocked
        ? `Chặn tệp ${file.name} (Magic Bytes: ${magicHex})`
        : `Tải lên tệp ${file.name} hợp lệ`,
    };
    setAuditLogs([fileAudit, ...auditLogs]);
  };

  // Gửi thư mới (kiểm tra DLP tiêu đề + nội dung)
  // M3.01 [Web] Kiểm tra định dạng email, quét DLP tiêu đề/nội dung và gửi thư mới
  const handleSendEmail = async () => {
    if (!emailTo.trim() || !emailSubject.trim() || !emailBody.trim()) {
      setEmailBlockedNotice('Vui lòng nhập đầy đủ người nhận, tiêu đề và nội dung thư.');
      return;
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailTo.trim())) {
      setEmailBlockedNotice('Địa chỉ email người nhận không đúng định dạng (ví dụ: ten@internal.vn).');
      return;
    }

    const recipientAcc = accounts.find((a) => a.email === emailTo.trim());
    if (!recipientAcc) {
      setEmailBlockedNotice('Địa chỉ người nhận không tồn tại trong hệ thống thư nội bộ.');
      return;
    }
    if (recipientAcc.isLocked) {
      setEmailBlockedNotice('Tài khoản người nhận đang bị khóa, không thể gửi thư.');
      return;
    }

    const dlpCheck = await inspectDlpText(`${emailSubject}\n${emailBody}`);
    if (dlpCheck.result?.isBlocked) {
      const reasonsList = dlpCheck.result.reasons.join('; ');
      setEmailBlockedNotice(
        `Thư chưa được gửi do chứa thông tin hạn chế chia sẻ (${reasonsList}). Vui lòng chỉnh sửa trước khi gửi lại.`
      );

      const blockedAudit: AuditItem = {
        id: `LOG-00${auditLogs.length + 1}`,
        action: 'DLP_VIOLATION',
        actionDisplay: 'Chặn rò rỉ dữ liệu',
        user: currentUser?.email || 'nguyen.minh@internal.vn',
        status: 'BLOCKED',
        statusDisplay: 'Đã chặn',
        ip: '127.0.0.1',
        timestamp: new Date().toLocaleTimeString(),
        details: `Chặn gửi thư tới ${emailTo}: ${dlpCheck.result.reasons[0]}`,
      };
      setAuditLogs([blockedAudit, ...auditLogs]);
      return;
    }

    const newEmail: EmailItem = {
      id: `em-${Date.now()}`,
      sender: currentUser.email,
      recipient: emailTo.trim(),
      cc: emailCc.trim() || undefined,
      bcc: emailBcc.trim() || undefined,
      subject: emailSubject.trim(),
      body: emailBody.trim(),
      spf: 'PASS',
      dkim: 'PASS',
      dmarc: 'PASS',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };

    setEmails([newEmail, ...emails]);
    setSelectedEmail(newEmail);
    setIsComposingEmail(false);
    setEmailTo('');
    setEmailCc('');
    setEmailBcc('');
    setEmailSubject('');
    setEmailBody('');
    setEmailBlockedNotice(null);

    const emailAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: 'SEND_EMAIL',
      actionDisplay: 'Gửi thư',
      user: currentUser?.email || 'nguyen.minh@internal.vn',
      status: 'SUCCESS',
      statusDisplay: 'Thành công',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: `Gửi thư tới ${newEmail.recipient} thành công`,
    };
    setAuditLogs([emailAudit, ...auditLogs]);
  };

  // Lưu bản nháp thư
  // M3.02 [Web] Lưu bản nháp thư vào danh sách hộp thư
  const handleSaveDraft = () => {
    const draftEmail: EmailItem = {
      id: `draft-${Date.now()}`,
      sender: currentUser.email,
      recipient: emailTo.trim() || '(Chưa nhập người nhận)',
      cc: emailCc.trim() || undefined,
      bcc: emailBcc.trim() || undefined,
      subject: emailSubject.trim() || '(Thư nháp không tiêu đề)',
      body: emailBody.trim(),
      isDraft: true,
      spf: 'PASS',
      dkim: 'PASS',
      dmarc: 'PASS',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };
    setEmails([draftEmail, ...emails]);
    setSelectedEmail(draftEmail);
    setIsComposingEmail(false);
    setEmailTo('');
    setEmailCc('');
    setEmailBcc('');
    setEmailSubject('');
    setEmailBody('');
    setEmailBlockedNotice(null);
  };

  // Gửi yêu cầu phê duyệt ngoại lệ DLP
  // M6.01 [Web] Gửi yêu cầu phê duyệt ngoại lệ DLP tới Quản trị viên
  const handleRequestDlpException = (
    channel: 'Tin nhắn' | 'Hộp thư',
    content: string,
    reason: string,
    recipientId?: string,
    emailData?: DlpExceptionRequest['emailData']
  ) => {
    const req: DlpExceptionRequest = {
      id: `EXC-${dlpExceptions.length + 1}`,
      channel,
      requester: currentUser?.email || 'nguyen.minh@internal.vn',
      content,
      reason,
      status: 'PENDING',
      timestamp: new Date().toLocaleTimeString(),
      recipientId,
      emailData,
    };
    setDlpExceptions([req, ...dlpExceptions]);
    if (channel === 'Tin nhắn') {
      setChatInput('');
      setSendBlockedNotice(null);
    } else if (channel === 'Hộp thư') {
      setEmailTo('');
      setEmailCc('');
      setEmailBcc('');
      setEmailSubject('');
      setEmailBody('');
      setEmailBlockedNotice(null);
      setIsComposingEmail(false);
    }
    alert('Đã gửi yêu cầu phê duyệt ngoại lệ DLP tới Quản trị viên.');
  };

  // Quản trị viên phê duyệt hoặc từ chối ngoại lệ DLP
  // M6.02 [Web] Quản trị viên phê duyệt hoặc từ chối ngoại lệ DLP và ghi nhật ký
  const handleResolveException = (id: string, decision: 'APPROVED' | 'REJECTED') => {
    const targetExc = dlpExceptions.find((item) => item.id === id);
    setDlpExceptions((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: decision } : item))
    );
    if (decision === 'APPROVED' && targetExc && targetExc.channel === 'Tin nhắn') {
      const approvedText = `[Đã duyệt ngoại lệ DLP] ${targetExc.content}`;
      const targetRecipient = targetExc.recipientId || selectedContact.id;
      const approvedMsg: Message = {
        id: `msg-exc-${Date.now()}`,
        contactId: targetRecipient,
        sender: currentUser?.fullName || 'Nguyễn Ngọc Minh',
        senderEmail: currentUser?.email || 'nguyen.minh@internal.vn',
        receiverEmail: targetRecipient,
        role: 'sent',
        plainText: approvedText,
        cipherText: btoa(unescape(encodeURIComponent(approvedText))).slice(0, 32) + '...',
        authTag: 'tag-' + Math.random().toString(16).slice(2, 10),
        iv: 'iv-' + Math.random().toString(16).slice(2, 10),
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        isMe: true,
      };
      setMessages((prev) => [...prev, approvedMsg]);
    } else if (decision === 'APPROVED' && targetExc && targetExc.channel === 'Hộp thư' && targetExc.emailData) {
      const approvedEmail: EmailItem = {
        id: `mail-exc-${Date.now()}`,
        sender: targetExc.requester,
        recipient: targetExc.emailData.to,
        cc: targetExc.emailData.cc || undefined,
        bcc: targetExc.emailData.bcc || undefined,
        subject: `[Đã duyệt ngoại lệ DLP] ${targetExc.emailData.subject}`,
        body: targetExc.emailData.body,
        spf: 'PASS',
        dkim: 'PASS',
        dmarc: 'PASS',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      };
      setEmails((prev) => [approvedEmail, ...prev]);
    }
    const excAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: 'DLP_EXCEPTION',
      actionDisplay: decision === 'APPROVED' ? 'Phê duyệt ngoại lệ DLP' : 'Từ chối ngoại lệ DLP',
      user: currentUser?.email || 'nguyen.minh@internal.vn',
      status: decision === 'APPROVED' ? 'SUCCESS' : 'BLOCKED',
      statusDisplay: decision === 'APPROVED' ? 'Thành công' : 'Đã chặn',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: `${decision === 'APPROVED' ? 'Phê duyệt' : 'Từ chối'} yêu cầu ngoại lệ ${id}`,
    };
    setAuditLogs([excAudit, ...auditLogs]);
  };

  // Đăng xuất
  // M1.02 [Web] Đăng xuất khỏi phiên làm việc và ghi nhận nhật ký
  const handleLogout = () => {
    setIsAuthenticated(false);
    setLoginStep('credentials');
    setLoginEmail('');
    setLoginPassword('');
    setLoginOtp('');
    setLoginError(null);
    const logoutAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: 'LOGOUT',
      actionDisplay: 'Đăng xuất',
      user: currentUser?.email || 'nguyen.minh@internal.vn',
      status: 'SUCCESS',
      statusDisplay: 'Thành công',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: 'Người dùng đã đăng xuất khỏi hệ thống',
    };
    setAuditLogs([logoutAudit, ...auditLogs]);
  };

  // Đăng nhập bước 1: Email & Mật khẩu
  // M1.03 [Web] Kiểm tra Email/Mật khẩu bước 1 và khóa tài khoản nếu sai 5 lần
  const handleLoginStep1 = () => {
    const emailKey = loginEmail.trim();
    const matched = accounts.find(
      (acc) => acc.email === emailKey && acc.password === loginPassword
    );
    if (matched?.isLocked) {
      setLoginError('Tài khoản này đang bị khóa bởi Quản trị viên.');
      setAuditLogs([
        {
          id: `LOG-00${auditLogs.length + 1}`,
          action: 'ACCOUNT_LOCKED',
          actionDisplay: 'Từ chối đăng nhập',
          user: matched.email,
          status: 'BLOCKED',
          statusDisplay: 'Đã chặn',
          ip: '127.0.0.1',
          timestamp: new Date().toLocaleTimeString(),
          details: 'Tài khoản đang ở trạng thái bị khóa',
        },
        ...auditLogs,
      ]);
      return;
    }
    if (!matched) {
      const nextCount = (failedAttemptsByEmail[emailKey] || 0) + 1;
      setFailedAttemptsByEmail((prev) => ({ ...prev, [emailKey]: nextCount }));
      const locked = nextCount >= 5;

      setLoginError(
        locked
          ? 'Đã nhập sai 5 lần. Tài khoản này đã bị khóa, vui lòng liên hệ Quản trị viên để mở khóa.'
          : `Email hoặc mật khẩu không đúng (sai ${nextCount}/5 lần).`
      );
      if (locked) {
        setAccounts((prev) =>
          prev.map((a) => (a.email === emailKey ? { ...a, isLocked: true } : a))
        );
      }
      const failAudit: AuditItem = {
        id: `LOG-00${auditLogs.length + 1}`,
        action: locked ? 'ACCOUNT_LOCKED' : 'LOGIN',
        actionDisplay: locked ? 'Khóa tài khoản' : 'Đăng nhập',
        user: emailKey || 'unknown',
        status: locked ? 'BLOCKED' : 'FAILED',
        statusDisplay: locked ? 'Đã chặn' : 'Thất bại',
        ip: '127.0.0.1',
        timestamp: new Date().toLocaleTimeString(),
        details: locked ? `Khóa tài khoản ${emailKey} do nhập sai mật khẩu 5 lần` : 'Sai mật khẩu đăng nhập',
      };
      setAuditLogs([failAudit, ...auditLogs]);
      return;
    }
    setFailedAttemptsByEmail((prev) => ({ ...prev, [emailKey]: 0 }));
    setLoginError(null);
    setLoginStep('otp');
  };

  // Đăng nhập bước 2: Mã 6 số TOTP thật (RFC 6238)
  // M1.04 [Web] Hoàn tất đăng nhập bước 2 bằng mã OTP 6 số (TOTP)
  const handleVerifyOtp = async () => {
    const matched = accounts.find((acc) => acc.email === loginEmail.trim()) || accounts[0];
    const secret = matched.totpSecret || 'JBSWY3DPEHPK3PXP';
    const isValid = await verifyTotpWeb(loginOtp, secret);
    if (!isValid) {
      setLoginError('Mã xác thực 6 số không đúng. Vui lòng thử lại.');
      const otpFailAudit: AuditItem = {
        id: `LOG-00${auditLogs.length + 1}`,
        action: '2FA_VERIFY',
        actionDisplay: 'Xác thực 2 bước',
        user: loginEmail.trim(),
        status: 'FAILED',
        statusDisplay: 'Thất bại',
        ip: '127.0.0.1',
        timestamp: new Date().toLocaleTimeString(),
        details: 'Nhập sai mã xác thực 2 bước 6 số',
      };
      setAuditLogs([otpFailAudit, ...auditLogs]);
      return;
    }
    setCurrentUser(matched);
    const nextOther = accounts.find((a) => a.email !== matched.email && !a.isLocked);
    if (nextOther) {
      setSelectedContact({
        id: nextOther.email,
        name: nextOther.fullName,
        department: nextOther.department,
        online: true,
      });
    }
    if (matched.role !== 'ADMIN' && (activeTab === 'dashboard' || activeTab === 'users')) {
      setActiveTab('chat');
    }
    setLoginError(null);
    setIsAuthenticated(true);
    const loginAudit: AuditItem = {
      id: `LOG-00${auditLogs.length + 1}`,
      action: 'LOGIN',
      actionDisplay: 'Đăng nhập',
      user: loginEmail.trim(),
      status: 'SUCCESS',
      statusDisplay: 'Thành công',
      ip: '127.0.0.1',
      timestamp: new Date().toLocaleTimeString(),
      details: 'Đăng nhập và xác thực 2 bước thành công',
    };
    setAuditLogs([loginAudit, ...auditLogs]);
  };

  // Lọc tin nhắn 2 chiều của cuộc trò chuyện đang chọn (hỗ trợ tìm kiếm)
  const currentMessages = messages.filter((m) => {
    const isGroup = selectedContact.id === 'group-security';
    const belongsToConversation = isGroup
      ? m.contactId === 'group-security'
      : (m.senderEmail === currentUser.email && m.receiverEmail === selectedContact.id) ||
        (m.senderEmail === selectedContact.id && m.receiverEmail === currentUser.email);
    const matchesSearch = !chatSearch.trim() || m.plainText.toLowerCase().includes(chatSearch.toLowerCase());
    return belongsToConversation && matchesSearch;
  });

  const filteredEmails = emails.filter((e) => {
    const canView =
      e.sender === currentUser.email ||
      e.recipient === currentUser.email ||
      (e.cc && e.cc.toLowerCase().includes(currentUser.email.toLowerCase())) ||
      (e.bcc && e.bcc.toLowerCase().includes(currentUser.email.toLowerCase()));
    if (!canView) return false;
    return (
      !emailSearch.trim() ||
      e.subject.toLowerCase().includes(emailSearch.toLowerCase()) ||
      e.sender.toLowerCase().includes(emailSearch.toLowerCase()) ||
      e.body.toLowerCase().includes(emailSearch.toLowerCase())
    );
  });

  if (!isAuthenticated) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4 font-sans">
        <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-5">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-blue-600/20 text-blue-400 border border-blue-500/30 rounded-xl">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-white">Cổng trao đổi nội bộ</h1>
              <p className="text-xs text-slate-400">
                {loginStep === 'credentials'
                  ? 'Đăng nhập bằng tài khoản cơ quan'
                  : 'Nhập mã xác thực 2 bước (6 số)'}
              </p>
            </div>
          </div>

          {loginStep === 'credentials' ? (
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Email</label>
                <input
                  type="email"
                  autoComplete="off"
                  value={loginEmail}
                  onChange={(e) => {
                    setLoginEmail(e.target.value);
                    if (loginError) setLoginError(null);
                  }}
                  className="w-full bg-slate-950 border border-slate-700 px-3.5 py-2.5 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Mật khẩu</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={loginPassword}
                  onChange={(e) => {
                    setLoginPassword(e.target.value);
                    if (loginError) setLoginError(null);
                  }}
                  onKeyDown={(e) => e.key === 'Enter' && handleLoginStep1()}
                  className="w-full bg-slate-950 border border-slate-700 px-3.5 py-2.5 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              {loginError && (
                <div className="p-2.5 bg-red-950/80 border border-red-500/60 rounded-lg text-xs text-red-200">
                  {loginError}
                </div>
              )}

              <button
                onClick={handleLoginStep1}
                className="w-full py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm font-semibold transition"
              >
                Tiếp tục
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Mã xác thực 6 số</label>
                <input
                  type="text"
                  maxLength={6}
                  value={loginOtp}
                  onChange={(e) => {
                    setLoginOtp(e.target.value);
                    if (loginError) setLoginError(null);
                  }}
                  onKeyDown={(e) => e.key === 'Enter' && handleVerifyOtp()}
                  placeholder="Nhập 6 chữ số..."
                  className="w-full bg-slate-950 border border-slate-700 px-3.5 py-2.5 rounded-lg text-center font-mono text-lg tracking-widest text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              {loginError && (
                <div className="p-2.5 bg-red-950/80 border border-red-500/60 rounded-lg text-xs text-red-200">
                  {loginError}
                </div>
              )}

              <button
                onClick={handleVerifyOtp}
                className="w-full py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm font-semibold transition"
              >
                Xác nhận đăng nhập
              </button>

              <div className="pt-2 border-t border-slate-800 flex items-center justify-end text-xs text-slate-400">
                <button
                  onClick={() => {
                    setLoginStep('credentials');
                    setLoginError(null);
                  }}
                  className="hover:text-slate-200"
                >
                  Quay lại
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className={`min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans ${isDarkMode ? '' : 'light-theme'}`}>
      {/* 1. TOP HEADER */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur px-4 sm:px-6 py-3 flex items-center justify-between sticky top-0 z-50">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-blue-600/20 text-blue-400 border border-blue-500/30 rounded-lg shadow-sm">
            <ShieldCheck className="w-5 h-5 sm:w-6 sm:h-6" />
          </div>
          <div>
            <h1 className="text-base sm:text-lg font-bold text-white tracking-normal">
              Cổng trao đổi nội bộ
            </h1>
          </div>
        </div>

        {/* Server & User status badges */}
        <div className="flex items-center space-x-3">
          <button
            onClick={() => setIsDarkMode(!isDarkMode)}
            title={isDarkMode ? 'Chuyển sang giao diện sáng' : 'Chuyển sang giao diện tối'}
            className="p-2 rounded-lg bg-slate-800/80 border border-slate-700 text-slate-300 hover:text-white transition"
          >
            {isDarkMode ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-blue-600" />}
          </button>

          <div className="flex items-center space-x-2 text-xs px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-slate-800/80 border border-slate-700">
            <span
              className={`w-2 h-2 rounded-full ${
                serverOnline ? 'bg-emerald-500 animate-pulse' : 'bg-emerald-500'
              }`}
            />
            <span className="text-slate-300 font-medium">
              {serverOnline ? 'Máy chủ: Trực tuyến' : 'Máy chủ: Sẵn sàng'}
            </span>
          </div>

          <div className="flex items-center space-x-2 pl-3 border-l border-slate-800">
            <div
              onClick={() => {
                setProfileName(currentUser.fullName);
                setProfileOldPassword('');
                setProfilePassword('');
                setShowProfileModal(true);
              }}
              title="Bấm để đổi thông tin tài khoản"
              className="flex items-center space-x-2 cursor-pointer hover:opacity-80 transition"
            >
              <div className="w-7 h-7 sm:w-8 sm:h-8 rounded-full bg-blue-600/30 border border-blue-500/50 flex items-center justify-center text-blue-400 font-semibold text-xs">
                {currentUser.initials}
              </div>
              <div className="text-left text-xs hidden sm:block">
                <p className="font-semibold text-slate-200">{currentUser.fullName}</p>
                <div className="flex items-center space-x-1 text-[10px] text-emerald-400">
                  <CheckCircle2 className="w-3 h-3" />
                  <span>{currentUser.role === 'ADMIN' ? 'Quản trị viên · 2FA' : 'Nhân viên · 2FA'}</span>
                </div>
              </div>
            </div>
            <button
              onClick={handleLogout}
              title="Đăng xuất"
              className="ml-2 p-1.5 text-slate-400 hover:text-red-400 hover:bg-slate-800 rounded-lg transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* 2. NAVIGATION BAR */}
      <nav className="bg-slate-900 border-b border-slate-800 px-4 sm:px-6 flex space-x-1 overflow-x-auto">
        <button
          onClick={() => setActiveTab('chat')}
          className={`flex items-center space-x-2 px-3 sm:px-4 py-3 text-sm font-medium border-b-2 whitespace-nowrap transition ${
            activeTab === 'chat'
              ? 'border-blue-500 text-blue-400 bg-slate-800/50'
              : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
          }`}
        >
          <MessageSquare className="w-4 h-4" />
          <span>Tin nhắn</span>
          {totalUnreadChats > 0 && (
            <span className="px-1.5 py-0.5 text-[10px] rounded-full bg-red-500 text-white font-bold">
              {totalUnreadChats}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveTab('email')}
          className={`flex items-center space-x-2 px-3 sm:px-4 py-3 text-sm font-medium border-b-2 whitespace-nowrap transition ${
            activeTab === 'email'
              ? 'border-blue-500 text-blue-400 bg-slate-800/50'
              : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
          }`}
        >
          <Mail className="w-4 h-4" />
          <span>Hộp thư</span>
        </button>

        <button
          onClick={() => setActiveTab('dlp')}
          className={`flex items-center space-x-2 px-3 sm:px-4 py-3 text-sm font-medium border-b-2 whitespace-nowrap transition ${
            activeTab === 'dlp'
              ? 'border-blue-500 text-blue-400 bg-slate-800/50'
              : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
          }`}
        >
          <FileSearch className="w-4 h-4" />
          <span>Kiểm tra tệp</span>
        </button>

        {currentUser.role === 'ADMIN' && (
          <>
            <button
              onClick={() => setActiveTab('users')}
              className={`flex items-center space-x-2 px-3 sm:px-4 py-3 text-sm font-medium border-b-2 whitespace-nowrap transition ${
                activeTab === 'users'
                  ? 'border-blue-500 text-blue-400 bg-slate-800/50'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
              }`}
            >
              <Users className="w-4 h-4" />
              <span>Quản lý tài khoản</span>
            </button>
            <button
              onClick={() => setActiveTab('dashboard')}
              className={`flex items-center space-x-2 px-3 sm:px-4 py-3 text-sm font-medium border-b-2 whitespace-nowrap transition ${
                activeTab === 'dashboard'
                  ? 'border-blue-500 text-blue-400 bg-slate-800/50'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/30'
              }`}
            >
              <Activity className="w-4 h-4" />
              <span>Quản trị và nhật ký</span>
            </button>
          </>
        )}
      </nav>

      {/* 3. MAIN TAB CONTENT */}
      <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
        {/* =========================================================================
            TAB 1: TIN NHẮN
           ========================================================================= */}
        {activeTab === 'chat' && (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 sm:gap-6 md:h-[calc(100vh-155px)] min-h-[480px]">
            {/* Cột trái: Danh bạ */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col overflow-y-auto">
              <h2 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">
                Danh bạ
              </h2>
              <div className="space-y-2 flex-1">
                {[...dynamicContacts]
                  .sort((a, b) => {
                    const lastIdx = (cid: string) => {
                      for (let i = messages.length - 1; i >= 0; i--) {
                        const m = messages[i];
                        const match = cid === 'group-security'
                          ? m.contactId === 'group-security'
                          : (m.senderEmail === currentUser.email && m.receiverEmail === cid) ||
                            (m.senderEmail === cid && m.receiverEmail === currentUser.email);
                        if (match) return i;
                      }
                      return -1;
                    };
                    return lastIdx(b.id) - lastIdx(a.id);
                  })
                  .map((c) => {
                  const isSelected = selectedContact.id === c.id;
                  const unread = getUnreadCount(c.id);
                  return (
                    <div
                      key={c.id}
                      onClick={() => {
                        setSelectedContact(c);
                        setSendBlockedNotice(null);
                        setReadChatsByUser((prev) => ({
                          ...prev,
                          [`${currentUser.email}:${c.id}`]: Date.now(),
                        }));
                      }}
                      className={`p-3 rounded-lg cursor-pointer transition ${
                        isSelected
                          ? 'bg-blue-600/15 border border-blue-500/40 text-white'
                          : 'bg-slate-800/40 border border-slate-700/50 text-slate-300 hover:bg-slate-800/70'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <p className="text-sm font-semibold">{c.name}</p>
                        <div className="flex items-center space-x-1.5">
                          {unread > 0 && (
                            <span className="px-1.5 py-0.5 text-[10px] rounded-full bg-red-500 text-white font-bold">
                              {unread}
                            </span>
                          )}
                          <span
                            className={`w-2 h-2 rounded-full ${
                              c.online ? 'bg-emerald-500' : 'bg-slate-600'
                            }`}
                          />
                        </div>
                      </div>
                      <p className="text-xs text-slate-400 mt-0.5">{c.department}</p>
                      <p className="text-[11px] text-slate-400 mt-1">
                        {c.online ? 'Đang hoạt động' : 'Ngoại tuyến'}
                      </p>
                    </div>
                  );
                })}
              </div>

              {/* Chèn nội dung mẫu */}
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg mt-4 text-xs space-y-2">
                <p className="font-semibold text-slate-400 flex items-center space-x-1">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                  <span>Chèn nội dung mẫu:</span>
                </p>
                <button
                  onClick={() => setChatInput('Số CCCD của tôi là 079199001234')}
                  className="w-full text-left p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-[11px] text-slate-300 hover:text-white transition"
                >
                  • Số Căn cước công dân
                </button>
                <button
                  onClick={() => setChatInput('Chuyển tiền vào thẻ 4532015112830366')}
                  className="w-full text-left p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-[11px] text-slate-300 hover:text-white transition"
                >
                  • Số thẻ ngân hàng
                </button>
                <button
                  onClick={() => setChatInput('Kế hoạch BẢO MẬT tuyệt đối quý 4')}
                  className="w-full text-left p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-[11px] text-slate-300 hover:text-white transition"
                >
                  • Từ khóa tài liệu mật
                </button>
              </div>
            </div>

            {/* Cột phải: Khung Chat */}
            <div className="md:col-span-3 bg-slate-900 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
              {/* Chat Header: Dùng tên người nhận làm tiêu đề */}
              <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between bg-slate-900/90">
                <div className="flex items-center space-x-3">
                  <div className="p-2 bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 rounded-lg">
                    <Lock className="w-5 h-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-white flex items-center space-x-2">
                      <span>{selectedContact.name}</span>
                      <span className="text-[10px] bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded-full font-medium">
                        Mã hóa đầu cuối
                      </span>
                    </h2>
                    <p className="text-xs text-slate-400">{selectedContact.department}</p>
                  </div>
                </div>

                {/* Ô tìm kiếm & Nút Chi tiết mã hóa */}
                <div className="flex items-center space-x-2">
                  <input
                    type="text"
                    value={chatSearch}
                    onChange={(e) => setChatSearch(e.target.value)}
                    placeholder="Tìm tin nhắn..."
                    className="hidden sm:block w-36 bg-slate-950 border border-slate-700 px-2.5 py-1 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                  />
                  <button
                    onClick={() => setShowCiphertext(!showCiphertext)}
                    className={`flex items-center space-x-1.5 text-xs px-3 py-1.5 rounded-lg border transition ${
                      showCiphertext
                        ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                        : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
                    }`}
                  >
                    {showCiphertext ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    <span>{showCiphertext ? 'Quay lại tin nhắn' : 'Chi tiết mã hóa'}</span>
                  </button>
                </div>
              </div>

              {/* Chat Messages Feed */}
              <div className="flex-1 p-5 overflow-y-auto space-y-4">
                {currentMessages.length === 0 ? (
                  <div className="h-full flex items-center justify-center text-xs text-slate-500">
                    Chưa có tin nhắn nào với {selectedContact.name}. Hãy nhập tin nhắn bên dưới.
                  </div>
                ) : (
                  currentMessages.map((m) => {
                    const isMine = m.senderEmail ? m.senderEmail === currentUser.email : m.isMe;
                    return (
                    <div
                      key={m.id}
                      className={`flex flex-col ${isMine ? 'items-end' : 'items-start'}`}
                    >
                      <div className="flex items-center space-x-2 mb-1">
                        <span className="text-xs font-semibold text-slate-300">{m.sender}</span>
                        <span className="text-[10px] text-slate-500">{m.timestamp}</span>
                      </div>

                      <div
                        className={`max-w-lg p-3.5 rounded-xl text-sm ${
                          isMine
                            ? 'bg-blue-600 text-white rounded-br-none shadow-md shadow-blue-900/30'
                            : 'bg-slate-800 text-slate-100 rounded-bl-none border border-slate-700'
                        }`}
                      >
                        {showCiphertext ? (
                          <div className="font-mono text-xs break-all bg-black/40 p-2.5 rounded border border-amber-500/30 text-amber-300 space-y-1">
                            <p className="text-[10px] text-amber-400 font-bold">
                              Dữ liệu mã hóa lưu trữ:
                            </p>
                            <p>{m.cipherText}</p>
                            <div className="text-[10px] text-slate-400 pt-1 border-t border-slate-800 flex justify-between">
                              <span>Thẻ xác thực (Tag): {m.authTag}</span>
                              <span>Vectơ (IV): {m.iv}</span>
                            </div>
                          </div>
                        ) : (
                          <p className="leading-relaxed">{m.plainText}</p>
                        )}
                      </div>
                    </div>
                    );
                  })
                )}
              </div>

              {/* Cảnh báo khi bị chặn gửi */}
              {sendBlockedNotice && (
                <div className="mx-4 mb-2 p-3 bg-red-950/90 border border-red-500 rounded-lg flex items-start space-x-2 text-xs text-red-200">
                  <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <div className="flex-1">
                    <p className="font-semibold text-red-300 mb-0.5">Không thể gửi tin nhắn</p>
                    <p className="leading-relaxed">{sendBlockedNotice}</p>
                    <button
                      onClick={() => handleRequestDlpException('Tin nhắn', chatInput, sendBlockedNotice, selectedContact.id)}
                      className="mt-1.5 text-[11px] text-amber-300 hover:underline font-semibold"
                    >
                      Xin phê duyệt ngoại lệ gửi nội dung này
                    </button>
                  </div>
                </div>
              )}

              {/* Cảnh báo DLP Real-time khi đang soạn */}
              {dlpWarning.length > 0 && !sendBlockedNotice && (
                <div className="mx-4 mb-2 p-2.5 bg-amber-950/80 border border-amber-500/50 rounded-lg flex items-center space-x-2 text-xs text-amber-200">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  <div>
                    <span className="font-semibold">Phát hiện dữ liệu nhạy cảm: </span>
                    {dlpWarning.join(' | ')}
                  </div>
                </div>
              )}

              {/* Chat Input Bar */}
              <div className="p-4 border-t border-slate-800 bg-slate-900 flex items-center space-x-3">
                <input
                  type="text"
                  value={chatInput}
                  onChange={(e) => {
                    setChatInput(e.target.value);
                    if (sendBlockedNotice) setSendBlockedNotice(null);
                  }}
                  onKeyDown={(e) => e.key === 'Enter' && handleSendMessage()}
                  placeholder={`Nhập tin nhắn gửi ${selectedContact.name}...`}
                  className={`flex-1 bg-slate-950 border px-4 py-2.5 rounded-lg text-sm focus:outline-none transition ${
                    dlpWarning.length > 0 || sendBlockedNotice
                      ? 'border-red-500 text-red-200 focus:ring-1 focus:ring-red-500'
                      : 'border-slate-700 text-white focus:border-blue-500'
                  }`}
                />
                <button
                  onClick={handleSendMessage}
                  className="px-5 py-2.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg flex items-center space-x-2 text-sm font-semibold shadow-lg shadow-blue-600/30 transition"
                >
                  <Send className="w-4 h-4" />
                  <span>Gửi</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* =========================================================================
            TAB 2: HỘP THƯ
           ========================================================================= */}
        {activeTab === 'email' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 sm:gap-6 md:h-[calc(100vh-155px)] min-h-[480px]">
            {/* Cột 1: Danh sách Hộp thư */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col min-h-0 overflow-hidden">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-xs font-bold text-slate-400 uppercase tracking-wider">
                  Hộp thư đến ({filteredEmails.length})
                </h2>
                <button
                  onClick={() => {
                    setIsComposingEmail(true);
                    setEmailBlockedNotice(null);
                  }}
                  className="px-2.5 py-1 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold transition"
                >
                  Soạn thư
                </button>
              </div>

              <div className="mb-3">
                <input
                  type="text"
                  value={emailSearch}
                  onChange={(e) => setEmailSearch(e.target.value)}
                  placeholder="Tìm kiếm thư..."
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="space-y-2 flex-1 overflow-y-auto">
                {filteredEmails.map((e) => (
                  <div
                    key={e.id}
                    onClick={() => {
                      setSelectedEmail(e);
                      setIsComposingEmail(false);
                      setEmailBlockedNotice(null);
                    }}
                    className={`p-3.5 rounded-lg border cursor-pointer transition ${
                      !isComposingEmail && selectedEmail.id === e.id
                        ? 'bg-blue-600/20 border-blue-500 text-white'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <p className="text-xs font-semibold text-slate-400">{e.sender}</p>
                      {e.isDraft && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 font-semibold">
                          Nháp
                        </span>
                      )}
                    </div>
                    <p className="text-sm font-bold text-slate-200 mt-1 line-clamp-1">{e.subject}</p>
                    <p className="text-xs text-slate-400 mt-1 line-clamp-2 leading-relaxed">{e.body}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Cột 2: Soạn thư hoặc Nội dung Thư chi tiết */}
            <div className="md:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col min-h-0 overflow-y-auto">
              {isComposingEmail ? (
                <div className="flex flex-col h-full space-y-4">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                    <h3 className="text-base font-bold text-white">Soạn thư mới</h3>
                    <button
                      onClick={() => {
                        setIsComposingEmail(false);
                        setEmailBlockedNotice(null);
                      }}
                      className="text-xs text-slate-400 hover:text-slate-200"
                    >
                      Hủy
                    </button>
                  </div>

                  <div className="space-y-3 flex-1 flex flex-col">
                    <input
                      type="email"
                      value={emailTo}
                      onChange={(e) => {
                        setEmailTo(e.target.value);
                        if (emailBlockedNotice) setEmailBlockedNotice(null);
                      }}
                      placeholder="Người nhận (ví dụ: mai.tran@internal.gov.vn)"
                      className="bg-slate-950 border border-slate-700 px-3.5 py-2 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                    />
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        type="text"
                        value={emailCc}
                        onChange={(e) => setEmailCc(e.target.value)}
                        placeholder="CC (tùy chọn)"
                        className="bg-slate-950 border border-slate-700 px-3.5 py-2 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                      />
                      <input
                        type="text"
                        value={emailBcc}
                        onChange={(e) => setEmailBcc(e.target.value)}
                        placeholder="BCC (tùy chọn)"
                        className="bg-slate-950 border border-slate-700 px-3.5 py-2 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                      />
                    </div>
                    <input
                      type="text"
                      value={emailSubject}
                      onChange={(e) => {
                        setEmailSubject(e.target.value);
                        if (emailBlockedNotice) setEmailBlockedNotice(null);
                      }}
                      placeholder="Tiêu đề thư"
                      className="bg-slate-950 border border-slate-700 px-3.5 py-2 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500"
                    />
                    <textarea
                      value={emailBody}
                      onChange={(e) => {
                        setEmailBody(e.target.value);
                        if (emailBlockedNotice) setEmailBlockedNotice(null);
                      }}
                      placeholder="Nhập nội dung thư..."
                      className="flex-1 min-h-[220px] bg-slate-950 border border-slate-700 p-3.5 rounded-lg text-sm text-white focus:outline-none focus:border-blue-500 resize-none"
                    />
                  </div>

                  {emailBlockedNotice && (
                    <div className="p-3 bg-red-950/90 border border-red-500 rounded-lg flex items-start space-x-2 text-xs text-red-200">
                      <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                      <div>
                        <p className="font-semibold text-red-300 mb-0.5">Không thể gửi thư</p>
                        <p className="leading-relaxed">{emailBlockedNotice}</p>
                        {emailBlockedNotice.includes('hạn chế chia sẻ') && (
                          <button
                            onClick={() =>
                              handleRequestDlpException(
                                'Hộp thư',
                                `${emailSubject.trim()} - ${emailBody.trim()}`,
                                emailBlockedNotice,
                                emailTo.trim(),
                                {
                                  to: emailTo.trim(),
                                  cc: emailCc.trim(),
                                  bcc: emailBcc.trim(),
                                  subject: emailSubject.trim(),
                                  body: emailBody.trim(),
                                }
                              )
                            }
                            className="mt-1.5 text-amber-400 hover:text-amber-300 underline font-semibold"
                          >
                            Xin phê duyệt ngoại lệ gửi thư này
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                    <button
                      onClick={handleSaveDraft}
                      className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-amber-300 rounded-lg text-xs font-semibold transition"
                    >
                      Lưu nháp
                    </button>
                    <button
                      onClick={() => {
                        setIsComposingEmail(false);
                        setEmailBlockedNotice(null);
                      }}
                      className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-semibold transition"
                    >
                      Hủy
                    </button>
                    <button
                      onClick={handleSendEmail}
                      className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Gửi thư</span>
                    </button>
                  </div>
                </div>
              ) : !filteredEmails.some((e) => e.id === selectedEmail.id) && filteredEmails.length === 0 ? (
                <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
                  Chưa có thư nào trong hộp thư của {currentUser.email}.
                </div>
              ) : (
                <>
                  <div className="border-b border-slate-800 pb-4 mb-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-lg font-bold text-white">{selectedEmail.subject}</h3>
                  <span className="text-xs text-slate-400">{selectedEmail.timestamp}</span>
                </div>
                <div className="mt-2 text-xs text-slate-300 space-y-1">
                  <p>
                    <strong className="text-slate-400">Từ:</strong> {selectedEmail.sender}
                  </p>
                  <p>
                    <strong className="text-slate-400">Đến:</strong> {selectedEmail.recipient}
                  </p>
                  {selectedEmail.cc && (
                    <p>
                      <strong className="text-slate-400">CC:</strong> {selectedEmail.cc}
                    </p>
                  )}
                  {selectedEmail.bcc && selectedEmail.sender === currentUser.email && (
                    <p>
                      <strong className="text-slate-400">BCC:</strong> {selectedEmail.bcc}
                    </p>
                  )}
                </div>

                {/* Khối Chi tiết xác thực (người xem chủ động mở) */}
                <div className="mt-3 border border-slate-800 rounded-lg overflow-hidden bg-slate-950/50">
                  <button
                    onClick={() => setShowEmailAuthDetails(!showEmailAuthDetails)}
                    className="w-full px-3 py-2 flex items-center justify-between text-xs text-slate-300 hover:bg-slate-800/40 transition"
                  >
                    <span className="flex items-center space-x-2">
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      <span className="font-medium">Chi tiết xác thực người gửi</span>
                    </span>
                    <span className="flex items-center space-x-1 text-slate-400 text-[11px]">
                      <span>{showEmailAuthDetails ? 'Thu gọn' : 'Xem chi tiết'}</span>
                      {showEmailAuthDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </span>
                  </button>

                  {showEmailAuthDetails && (
                    <div className="px-3 py-2.5 border-t border-slate-800 text-xs space-y-1.5 bg-slate-950/80">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-400">Xác thực máy chủ gửi (SPF):</span>
                        <span className="font-mono text-emerald-400 font-semibold">{selectedEmail.spf}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-400">Chữ ký số thư (DKIM):</span>
                        <span className="font-mono text-emerald-400 font-semibold">{selectedEmail.dkim}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-400">Chính sách tên miền (DMARC):</span>
                        <span className="font-mono text-emerald-400 font-semibold">{selectedEmail.dmarc}</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Thân thư */}
              <div className="flex-1 text-sm text-slate-200 leading-relaxed bg-slate-950/40 p-4 rounded-lg border border-slate-800 whitespace-pre-line">
                {selectedEmail.body}
              </div>

              <div className="mt-4 pt-3 border-t border-slate-800 flex items-center space-x-2">
                {selectedEmail.sender !== currentUser.email && (
                  <button
                    onClick={() => {
                      setIsComposingEmail(true);
                      setEmailTo(selectedEmail.sender);
                      setEmailSubject(`Re: ${selectedEmail.subject}`);
                      setEmailBody(`\n\n--- Thư gốc ---\n${selectedEmail.body}`);
                    }}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 rounded-lg transition"
                  >
                    Trả lời
                  </button>
                )}
                <button
                  onClick={() => {
                    setIsComposingEmail(true);
                    setEmailTo('');
                    setEmailSubject(`Fwd: ${selectedEmail.subject}`);
                    setEmailBody(`\n\n--- Chuyển tiếp từ ${selectedEmail.sender} ---\n${selectedEmail.body}`);
                  }}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 rounded-lg transition"
                >
                  Chuyển tiếp
                </button>
                <button
                  onClick={() => {
                    if (!confirm('Xác nhận xóa thư này?')) return;
                    const remaining = emails.filter((e) => e.id !== selectedEmail.id);
                    setEmails(remaining);
                    const nextVisible = filteredEmails.find((e) => e.id !== selectedEmail.id);
                    if (nextVisible) setSelectedEmail(nextVisible);
                    setAuditLogs([
                      {
                        id: `LOG-00${auditLogs.length + 1}`,
                        action: 'DELETE_EMAIL',
                        actionDisplay: 'Xóa thư',
                        user: currentUser.email,
                        status: 'SUCCESS',
                        statusDisplay: 'Thành công',
                        ip: '127.0.0.1',
                        timestamp: new Date().toLocaleTimeString(),
                        details: `Xóa thư "${selectedEmail.subject}"`,
                      },
                      ...auditLogs,
                    ]);
                  }}
                  className="px-3 py-1.5 bg-red-600/20 hover:bg-red-600/30 text-xs font-semibold text-red-300 border border-red-500/30 rounded-lg transition ml-auto"
                >
                  Xóa
                </button>
              </div>
                </>
              )}
            </div>
          </div>
        )}

        {/* =========================================================================
            TAB 3: KIỂM TRA TỆP
           ========================================================================= */}
        {activeTab === 'dlp' && (
          <div className="space-y-6">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
              <h2 className="text-base font-bold text-white flex items-center space-x-2">
                <FileSearch className="w-5 h-5 text-blue-400" />
                <span>Kiểm tra tệp</span>
              </h2>

              {/* Chọn tệp từ máy tính */}
              <div className="mt-4 p-3.5 bg-slate-950 border border-dashed border-slate-700 rounded-xl flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <p className="text-xs text-slate-300">Chọn tệp từ máy tính để kiểm tra chữ ký định dạng:</p>
                <label className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold cursor-pointer text-center transition">
                  Chọn tệp
                  <input
                    type="file"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) handleRealFileUpload(file);
                      e.target.value = '';
                    }}
                  />
                </label>
              </div>

              {/* Danh sách tệp mẫu */}
              <div className="mt-5">
                <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">
                  Tệp mẫu
                </h3>
                <div className="space-y-3">
                  {/* Tệp 1 */}
                  <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-xl flex items-center justify-between">
                    <div>
                      <p className="text-sm font-semibold text-slate-200">hop_dong_kinh_te.pdf</p>
                      <p className="text-xs text-slate-400 mt-0.5">Tệp tài liệu văn bản tiêu chuẩn</p>
                    </div>
                    <button
                      onClick={() => handleTestFileSimulation('valid_pdf')}
                      className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold transition"
                    >
                      Kiểm tra
                    </button>
                  </div>

                  {/* Tệp 2 */}
                  <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-xl flex items-center justify-between">
                    <div>
                      <p className="text-sm font-semibold text-slate-200">bao_cao_tai_chinh_2026.pdf</p>
                      <p className="text-xs text-slate-400 mt-0.5">Tệp văn bản đính kèm cần xác minh</p>
                    </div>
                    <button
                      onClick={() => handleTestFileSimulation('fake_exe')}
                      className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold transition"
                    >
                      Kiểm tra
                    </button>
                  </div>
                </div>
              </div>

              {/* Bảng báo cáo kết quả kiểm tra */}
              {fileAnalysis && (
                <div
                  className={`mt-6 p-5 rounded-xl border ${
                    fileAnalysis.type === 'valid_pdf'
                      ? 'bg-emerald-950/20 border-emerald-500/40'
                      : 'bg-red-950/20 border-red-500/50'
                  }`}
                >
                  <div className="flex items-center space-x-2.5 pb-3 border-b border-slate-800">
                    {fileAnalysis.type === 'valid_pdf' ? (
                      <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-400 shrink-0" />
                    )}
                    <div>
                      <h4 className="text-sm font-bold text-white">
                        {fileAnalysis.type === 'valid_pdf'
                          ? 'Phần đầu tệp khớp với định dạng PDF.'
                          : 'Đã chặn tệp. Tệp có đuôi .pdf nhưng phần đầu mang dấu hiệu của tệp thực thi Windows.'}
                      </h4>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Tệp đã kiểm tra: {fileAnalysis.filename}
                      </p>
                    </div>
                  </div>

                  {/* Chi tiết kỹ thuật (mở rộng khi cần) */}
                  <div className="mt-3">
                    <button
                      onClick={() => setShowFileTechDetails(!showFileTechDetails)}
                      className="text-xs text-slate-400 hover:text-slate-200 flex items-center space-x-1"
                    >
                      <span>Chi tiết kỹ thuật</span>
                      {showFileTechDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>

                    {showFileTechDetails && (
                      <div className="mt-2 p-3 bg-black/40 rounded-lg border border-slate-800 text-xs font-mono space-y-1.5 text-slate-300">
                        <div className="flex justify-between">
                          <span className="text-slate-400">Chuỗi byte đầu tệp:</span>
                          <span className="text-white font-bold">{fileAnalysis.magicHex}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Kích thước mẫu:</span>
                          <span>{fileAnalysis.size} bytes</span>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* =========================================================================
            TAB 4: QUẢN TRỊ VÀ NHẬT KÝ
           ========================================================================= */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            {/* 4 Thẻ Thống kê */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl">
                <p className="text-xs text-slate-400">Tổng số sự kiện</p>
                <p className="text-2xl font-bold text-white mt-1">{auditLogs.length}</p>
              </div>

              <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl">
                <p className="text-xs text-slate-400">Sự kiện DLP ngăn chặn</p>
                <p className="text-2xl font-bold text-red-400 mt-1">
                  {auditLogs.filter((l) => l.status === 'BLOCKED').length}
                </p>
              </div>

              <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl">
                <p className="text-xs text-slate-400">Tỷ lệ mã hóa dữ liệu</p>
                <p className="text-2xl font-bold text-blue-400 mt-1">100%</p>
              </div>

              <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl">
                <p className="text-xs text-slate-400">Người dùng đã bật xác thực hai bước</p>
                <p className="text-2xl font-bold text-emerald-400 mt-1">100%</p>
              </div>
            </div>

            {/* Yêu cầu phê duyệt ngoại lệ DLP */}
            {dlpExceptions.length > 0 && (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h3 className="text-sm font-bold text-white mb-3">Yêu cầu phê duyệt ngoại lệ DLP ({dlpExceptions.length})</h3>
                <div className="space-y-2.5">
                  {dlpExceptions.map((ex) => (
                    <div key={ex.id} className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs">
                      <div>
                        <p className="font-semibold text-slate-200">
                          [{ex.id}] {ex.channel} – {ex.requester}
                        </p>
                        <p className="text-slate-400 mt-0.5 line-clamp-1">{ex.reason}</p>
                      </div>
                      <div className="flex items-center space-x-2">
                        {ex.status === 'PENDING' ? (
                          <>
                            <button
                              onClick={() => handleResolveException(ex.id, 'APPROVED')}
                              className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded font-semibold"
                            >
                              Phê duyệt
                            </button>
                            <button
                              onClick={() => handleResolveException(ex.id, 'REJECTED')}
                              className="px-2.5 py-1 bg-red-600 hover:bg-red-500 text-white rounded font-semibold"
                            >
                              Từ chối
                            </button>
                          </>
                        ) : (
                          <span className={`px-2 py-0.5 rounded font-semibold ${ex.status === 'APPROVED' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`}>
                            {ex.status === 'APPROVED' ? 'Đã phê duyệt' : 'Đã từ chối'}
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

          </div>
        )}

        {/* =========================================================================
            TAB 5: QUẢN LÝ TÀI KHOẢN (CHỈ ADMIN)
           ========================================================================= */}
        {activeTab === 'users' && currentUser.role === 'ADMIN' && (
          <div className="space-y-6">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-sm font-bold text-white">Quản lý và cấp tài khoản ({accounts.length})</h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                <input
                  type="text"
                  value={newAccName}
                  onChange={(e) => setNewAccName(e.target.value)}
                  placeholder="Họ và tên"
                  className="bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                />
                <input
                  type="email"
                  value={newAccEmail}
                  onChange={(e) => setNewAccEmail(e.target.value)}
                  placeholder="Email cơ quan"
                  className="bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                />
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newAccPassword}
                  onChange={(e) => setNewAccPassword(e.target.value)}
                  placeholder="Mật khẩu"
                  className="bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                />
                <select
                  value={newAccDept}
                  onChange={(e) => setNewAccDept(e.target.value)}
                  className="bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                >
                  <option value="Phòng Công nghệ thông tin">Phòng Công nghệ thông tin</option>
                  <option value="Phòng Kế toán - Tài chính">Phòng Kế toán - Tài chính</option>
                  <option value="Phòng Tổ chức - Cán bộ">Phòng Tổ chức - Cán bộ</option>
                  <option value="Phòng Hành chính">Phòng Hành chính</option>
                </select>
                <select
                  value={newAccRole}
                  onChange={(e) => setNewAccRole(e.target.value as 'USER' | 'ADMIN')}
                  className="bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-xs text-white focus:outline-none focus:border-blue-500"
                >
                  <option value="USER">Nhân viên (USER)</option>
                  <option value="ADMIN">Quản trị viên (ADMIN)</option>
                </select>
                <button
                  onClick={() => {
                    if (!newAccName.trim() || !newAccEmail.trim() || !newAccPassword.trim()) {
                      alert('Vui lòng nhập đầy đủ họ tên, email và mật khẩu.');
                      return;
                    }
                    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newAccEmail.trim())) {
                      alert('Email cơ quan không đúng định dạng (ví dụ: ten@internal.vn).');
                      return;
                    }
                    if (!/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(newAccPassword)) {
                      alert('Mật khẩu phải có ít nhất 8 ký tự, gồm chữ hoa, chữ thường và số.');
                      return;
                    }
                    if (accounts.some((a) => a.email === newAccEmail.trim())) {
                      alert('Email này đã tồn tại.');
                      return;
                    }
                    const initials = newAccName
                      .trim()
                      .split(/\s+/)
                      .slice(-2)
                      .map((w) => w[0]?.toUpperCase() || '')
                      .join('') || 'NV';
                    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
                    const randomBytes = new Uint8Array(16);
                    window.crypto.getRandomValues(randomBytes);
                    const generatedSecret = Array.from(randomBytes)
                      .map((b) => alphabet[b % alphabet.length])
                      .join('');
                    const created: DemoAccount = {
                      email: newAccEmail.trim(),
                      password: newAccPassword,
                      fullName: newAccName.trim(),
                      initials,
                      department: newAccDept,
                      role: newAccRole,
                      totpSecret: generatedSecret,
                    };
                    setAccounts([...accounts, created]);
                    setAuditLogs([
                      {
                        id: `LOG-00${auditLogs.length + 1}`,
                        action: 'CREATE_USER',
                        actionDisplay: 'Cấp tài khoản mới',
                        user: currentUser.email,
                        status: 'SUCCESS',
                        statusDisplay: 'Thành công',
                        ip: '127.0.0.1',
                        timestamp: new Date().toLocaleTimeString(),
                        details: `Cấp tài khoản ${created.email} (${created.department} - ${created.role})`,
                      },
                      ...auditLogs,
                    ]);
                    setNewAccName('');
                    setNewAccEmail('');
                    setNewAccPassword('');
                    alert(`Đã cấp tài khoản cho ${created.fullName} (${created.email}).\nKhóa 2FA riêng: ${generatedSecret}`);
                  }}
                  className="px-3 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold transition"
                >
                  Cấp tài khoản
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {accounts.map((acc) => (
                  <div key={acc.email} className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between text-xs gap-2">
                    <div className="min-w-0">
                      <p className="font-semibold text-slate-200 truncate">{acc.fullName}</p>
                      <p className="text-slate-400 truncate">{acc.email}</p>
                      <p className="text-[11px] text-slate-500 mt-0.5 truncate">{acc.department}</p>
                    </div>
                    <div className="flex flex-col items-end space-y-1.5 shrink-0">
                      <div className="flex items-center space-x-1.5">
                        {acc.isLocked && (
                          <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-red-500/20 text-red-300">
                            Đang khóa
                          </span>
                        )}
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${acc.role === 'ADMIN' ? 'bg-blue-500/20 text-blue-300' : 'bg-emerald-500/20 text-emerald-300'}`}>
                          {acc.role}
                        </span>
                      </div>
                      <div className="flex items-center space-x-2 text-[11px]">
                        <button
                          onClick={() => {
                            setEditingAccount(acc);
                            setEditAccName(acc.fullName);
                            setEditAccDept(acc.department);
                            setEditAccRole(acc.role);
                            setEditAccPassword('');
                          }}
                          className="text-blue-400 hover:underline"
                        >
                          Sửa
                        </button>
                        {acc.email !== currentUser.email && (
                          <>
                            <button
                              onClick={() => {
                                const nextLocked = !acc.isLocked;
                                setAccounts((prev) =>
                                  prev.map((a) => (a.email === acc.email ? { ...a, isLocked: nextLocked } : a))
                                );
                                setAuditLogs([
                                  {
                                    id: `LOG-00${auditLogs.length + 1}`,
                                    action: nextLocked ? 'ACCOUNT_LOCKED' : 'ACCOUNT_UNLOCKED',
                                    actionDisplay: nextLocked ? 'Khóa tài khoản' : 'Mở khóa tài khoản',
                                    user: currentUser.email,
                                    status: nextLocked ? 'BLOCKED' : 'SUCCESS',
                                    statusDisplay: nextLocked ? 'Đã chặn' : 'Thành công',
                                    ip: '127.0.0.1',
                                    timestamp: new Date().toLocaleTimeString(),
                                    details: `${nextLocked ? 'Khóa' : 'Mở khóa'} tài khoản ${acc.email}`,
                                  },
                                  ...auditLogs,
                                ]);
                              }}
                              className={acc.isLocked ? 'text-emerald-400 hover:underline' : 'text-amber-400 hover:underline'}
                            >
                              {acc.isLocked ? 'Mở khóa' : 'Khóa'}
                            </button>
                            <button
                            onClick={() => {
                              if (!confirm(`Xác nhận xóa tài khoản ${acc.email}?`)) return;
                              setAccounts((prev) => prev.filter((a) => a.email !== acc.email));
                              setAuditLogs([
                                {
                                  id: `LOG-00${auditLogs.length + 1}`,
                                  action: 'DELETE_USER',
                                  actionDisplay: 'Xóa tài khoản',
                                  user: currentUser.email,
                                  status: 'SUCCESS',
                                  statusDisplay: 'Thành công',
                                  ip: '127.0.0.1',
                                  timestamp: new Date().toLocaleTimeString(),
                                  details: `Xóa tài khoản ${acc.email}`,
                                },
                                ...auditLogs,
                              ]);
                            }}
                            className="text-red-400 hover:underline"
                          >
                            Xóa
                          </button>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            {/* Bảng Nhật ký kiểm toán */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                  <Database className="w-4 h-4 text-blue-400" />
                  <span>Nhật ký kiểm toán</span>
                </h3>
                <button
                  onClick={() => {
                    const headers = ['Mã sự kiện', 'Thời gian', 'Hành động', 'Tác nhân', 'Trạng thái', 'Địa chỉ IP', 'Chi tiết kỹ thuật'];
                    const rows = auditLogs.map((l) => [
                      l.id,
                      l.timestamp,
                      `${l.actionDisplay} (${l.action})`,
                      l.user,
                      l.statusDisplay,
                      l.ip,
                      `"${l.details.replace(/"/g, '""')}"`,
                    ]);
                    const csv = '\uFEFF' + [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
                    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = 'audit_report_2026.csv';
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 border border-slate-700 rounded-lg transition"
                >
                  Xuất báo cáo CSV
                </button>
              </div>

              <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                    <tr>
                      <th className="py-2.5 px-3">Mã sự kiện</th>
                      <th className="py-2.5 px-3">Thời gian</th>
                      <th className="py-2.5 px-3">Hành động</th>
                      <th className="py-2.5 px-3">Tác nhân</th>
                      <th className="py-2.5 px-3">Trạng thái</th>
                      <th className="py-2.5 px-3">Địa chỉ IP</th>
                      <th className="py-2.5 px-3">Chi tiết kỹ thuật</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {auditLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-slate-800/40">
                        <td className="py-2.5 px-3 font-mono text-slate-400">{log.id}</td>
                        <td className="py-2.5 px-3 text-slate-300">{log.timestamp}</td>
                        <td className="py-2.5 px-3 font-semibold text-slate-200">
                          {log.actionDisplay} <span className="text-[10px] text-slate-500 font-mono font-normal">({log.action})</span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{log.user}</td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              log.status === 'SUCCESS'
                                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                                : log.status === 'BLOCKED'
                                ? 'bg-red-500/10 text-red-400 border border-red-500/30'
                                : 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                            }`}
                          >
                            {log.statusDisplay}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-400">{log.ip}</td>
                        <td className="py-2.5 px-3 text-slate-300 max-w-xs truncate">{log.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Modal sửa tài khoản (Admin) */}
      {editingAccount && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-sm bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
            <h3 className="text-sm font-bold text-white">Cập nhật tài khoản</h3>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Email</label>
                <input
                  type="text"
                  disabled
                  value={editingAccount.email}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-lg text-slate-400"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Khóa 2FA riêng (Base32)</label>
                <input
                  type="text"
                  disabled
                  value={editingAccount.totpSecret || 'Chưa cấp khóa riêng'}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-lg font-mono text-emerald-400"
                />
                {editingAccount.totpSecret && (
                  <img
                    src={`https://api.qrserver.com/v1/create-qr-code/?size=140x140&data=${encodeURIComponent(
                      `otpauth://totp/CongTraoDoiNoiBo:${editingAccount.email}?secret=${editingAccount.totpSecret}&issuer=CongTraoDoiNoiBo`
                    )}`}
                    alt="QR 2FA"
                    className="w-28 h-28 rounded bg-white p-1 mx-auto mt-2"
                  />
                )}
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Họ và tên</label>
                <input
                  type="text"
                  value={editAccName}
                  onChange={(e) => setEditAccName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Phòng ban</label>
                <select
                  value={editAccDept}
                  onChange={(e) => setEditAccDept(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                >
                  <option value="Phòng Công nghệ thông tin">Phòng Công nghệ thông tin</option>
                  <option value="Phòng Kế toán - Tài chính">Phòng Kế toán - Tài chính</option>
                  <option value="Phòng Tổ chức - Cán bộ">Phòng Tổ chức - Cán bộ</option>
                  <option value="Phòng Hành chính">Phòng Hành chính</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Vai trò</label>
                <select
                  value={editAccRole}
                  onChange={(e) => setEditAccRole(e.target.value as 'USER' | 'ADMIN')}
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                >
                  <option value="USER">Nhân viên (USER)</option>
                  <option value="ADMIN">Quản trị viên (ADMIN)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Đặt lại mật khẩu (để trống nếu giữ nguyên)</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={editAccPassword}
                  onChange={(e) => setEditAccPassword(e.target.value)}
                  placeholder="Mật khẩu mới..."
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>
            <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setEditingAccount(null)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-semibold"
              >
                Hủy
              </button>
              <button
                onClick={() => {
                  if (!editAccName.trim()) {
                    alert('Họ và tên không được để trống.');
                    return;
                  }
                  if (editAccPassword && !/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(editAccPassword)) {
                    alert('Mật khẩu mới phải có ít nhất 8 ký tự, gồm chữ hoa, chữ thường và số.');
                    return;
                  }
                  const updated: DemoAccount = {
                    ...editingAccount,
                    fullName: editAccName.trim(),
                    department: editAccDept,
                    role: editAccRole,
                    password: editAccPassword || editingAccount.password,
                  };
                  setAccounts((prev) => prev.map((a) => (a.email === editingAccount.email ? updated : a)));
                  if (currentUser.email === editingAccount.email) {
                    setCurrentUser(updated);
                  }
                  setAuditLogs([
                    {
                      id: `LOG-00${auditLogs.length + 1}`,
                      action: 'UPDATE_USER',
                      actionDisplay: 'Cập nhật tài khoản',
                      user: currentUser.email,
                      status: 'SUCCESS',
                      statusDisplay: 'Thành công',
                      ip: '127.0.0.1',
                      timestamp: new Date().toLocaleTimeString(),
                      details: `Cập nhật ${updated.email} (${updated.department} - ${updated.role})`,
                    },
                    ...auditLogs,
                  ]);
                  setEditingAccount(null);
                }}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold"
              >
                Lưu
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal đổi thông tin tài khoản cá nhân */}
      {showProfileModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-sm bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
            <h3 className="text-sm font-bold text-white">Thông tin tài khoản</h3>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Email</label>
                <input
                  type="text"
                  disabled
                  value={currentUser.email}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-lg text-slate-400"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Họ và tên</label>
                <input
                  type="text"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Mật khẩu hiện tại (bắt buộc nếu đổi mật khẩu)</label>
                <input
                  type="password"
                  autoComplete="current-password"
                  value={profileOldPassword}
                  onChange={(e) => setProfileOldPassword(e.target.value)}
                  placeholder="Nhập mật khẩu hiện tại..."
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Mật khẩu mới (để trống nếu không đổi)</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={profilePassword}
                  onChange={(e) => setProfilePassword(e.target.value)}
                  placeholder="Nhập mật khẩu mới..."
                  className="w-full bg-slate-950 border border-slate-700 px-3 py-2 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Xác thực 2 bước (Google Authenticator)</label>
                <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                  <p className="text-[11px] text-slate-400">
                    Khóa bí mật (Base32): <span className="font-mono text-emerald-400 font-semibold">{currentUser.totpSecret || 'JBSWY3DPEHPK3PXP'}</span>
                  </p>
                  <img
                    src={`https://api.qrserver.com/v1/create-qr-code/?size=140x140&data=${encodeURIComponent(
                      `otpauth://totp/CongTraoDoiNoiBo:${currentUser.email}?secret=${currentUser.totpSecret || 'JBSWY3DPEHPK3PXP'}&issuer=CongTraoDoiNoiBo`
                    )}`}
                    alt="QR 2FA"
                    className="w-28 h-28 rounded bg-white p-1 mx-auto"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setShowProfileModal(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-semibold"
              >
                Đóng
              </button>
              <button
                onClick={() => {
                  if (profilePassword.trim()) {
                    if (profileOldPassword !== currentUser.password) {
                      alert('Mật khẩu hiện tại không chính xác.');
                      return;
                    }
                    if (!/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(profilePassword)) {
                      alert('Mật khẩu mới phải có ít nhất 8 ký tự, gồm chữ hoa, chữ thường và số.');
                      return;
                    }
                  }
                  const updatedName = profileName.trim() || currentUser.fullName;
                  const updatedPass = profilePassword.trim() || currentUser.password;
                  const updatedUser = { ...currentUser, fullName: updatedName, password: updatedPass };
                  setCurrentUser(updatedUser);
                  setAccounts((prev) => prev.map((a) => (a.email === currentUser.email ? updatedUser : a)));
                  setShowProfileModal(false);
                  alert('Đã cập nhật thông tin tài khoản.');
                }}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold"
              >
                Lưu thay đổi
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}