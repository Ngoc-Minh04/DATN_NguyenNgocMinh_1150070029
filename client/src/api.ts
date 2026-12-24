const API_BASE = (import.meta as any).env?.VITE_API_BASE_URL || 'http://localhost:5000/api/v1';

export async function checkServerHealth() {
  try {
    const res = await fetch(`${API_BASE}/health`, { signal: AbortSignal.timeout(3000) });
    return await res.json();
  } catch (error) {
    return { status: 'OFFLINE' };
  }
}

const WORD_TO_DIGIT: Record<string, string> = {
  khong: '0', ko: '0', k: '0', mot: '1', hai: '2', ba: '3', bon: '4', tu: '4',
  nam: '5', lam: '5', nham: '5', sau: '6', bay: '7', tam: '8', chin: '9', chim: '9', chinh: '9',
  zero: '0', one: '1', two: '2', three: '3', four: '4',
  five: '5', six: '6', seven: '7', eight: '8', nine: '9',
};

function stripAccents(str: string): string {
  return str
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd');
}

function normalizeSpokenNumbers(text: string): string {
  const noAccent = stripAccents(text);
  const tokens = noAccent.split(/[^a-z0-9]+/).filter(Boolean);
  let out = '';
  for (const t of tokens) {
    const collapsed = t.replace(/(.)\1+/g, '$1');
    if (WORD_TO_DIGIT[collapsed]) out += WORD_TO_DIGIT[collapsed];
    else if (/^\d+$/.test(t)) out += t;
    else out += ' ';
  }
  return `${text} ${out}`;
}

// M2.02 [Web] Gửi văn bản lên API DLP (hoặc tự kiểm tra dự phòng trên trình duyệt) | dùng cho M2, M3
export async function inspectDlpText(text: string) {
  try {
    const res = await fetch(`${API_BASE}/dlp/inspect/text`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) throw new Error('API error');
    const data = await res.json();
    if (!data || typeof data.result?.isBlocked !== 'boolean') {
      throw new Error('Invalid DLP response');
    }
    return data;
  } catch (err) {
    // Client-side fallback inspection if offline
    const normalizedText = normalizeSpokenNumbers(text);
    const cccdMatches = [...normalizedText.matchAll(/(?:\D|^)(0\d{11})(?:\D|$)/g)]
      .map((m) => m[1])
      .filter((cccd) => {
        if (/^(\d)\1{11}$/.test(cccd)) return false;
        const province = parseInt(cccd.slice(0, 3), 10);
        return province >= 1 && province <= 96;
      });
    const hasCccd = cccdMatches.length > 0;
    const cardMatches = normalizedText.match(/\b(?:\d[ -]*?){13,16}\b/g) || [];
    const hasCard = cardMatches.some((raw) => {
      const clean = raw.replace(/\D/g, '');
      if (/^(\d)\1+$/.test(clean)) return false;
      if (!/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})$/.test(clean)) return false;
      let sum = 0;
      let shouldDouble = false;
      for (let i = clean.length - 1; i >= 0; i--) {
        let digit = parseInt(clean.charAt(i), 10);
        if (shouldDouble) {
          digit *= 2;
          if (digit > 9) digit -= 9;
        }
        sum += digit;
        shouldDouble = !shouldDouble;
      }
      return sum % 10 === 0;
    });
    const hasSecret = /confidential|top\s*secret|bao\s*mat|tai\s*lieu\s*mat|tuyet\s*mat|bang\s*luong/i.test(stripAccents(text));
    const reasons: string[] = [];
    if (hasCccd) reasons.push('Phát hiện Căn cước công dân (CCCD) 12 chữ số.');
    if (hasCard) reasons.push('Phát hiện số thẻ thanh toán (Visa/Mastercard).');
    if (hasSecret) reasons.push('Phát hiện từ khóa mật/tài liệu nhạy cảm.');

    return {
      passed: reasons.length === 0,
      result: {
        isBlocked: reasons.length > 0,
        reasons,
      },
    };
  }
}

// M4.03 [Web] Gửi tệp lên API kiểm tra Magic Bytes (hoặc tự đọc 4 byte đầu nếu offline)
export async function inspectDlpFile(file: File) {
  try {
    const formData = new FormData();
    formData.append('attachment', file);
    const res = await fetch(`${API_BASE}/dlp/inspect/file`, {
      method: 'POST',
      body: formData,
    });
    if (res.status === 403) {
      return {
        status: 403,
        data: await res.json(),
      };
    }
    if (!res.ok) throw new Error('API error');
    const data = await res.json();
    if (data?.reasons?.length) {
      return { status: 403, data };
    }
    return {
      status: res.status,
      data,
    };
  } catch (err) {
    // Client fallback check using ArrayBuffer
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer.slice(0, 4));
    const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const ext = file.name.split('.').pop()?.toLowerCase();
    const reasons: string[] = [];

    if (hex.startsWith('4D5A')) {
      reasons.push('CẢNH BÁO NGUY HIỂM: Tệp chứa mã thực thi nhị phân PE/EXE (Magic bytes: 4D 5A).');
      if (ext !== 'exe') {
        reasons.push(`Phát hiện hành vi giả mạo đuôi tệp: Khai báo .${ext} nhưng là file thực thi .exe`);
      }
    } else if (ext === 'pdf' && !hex.startsWith('25504446')) {
      reasons.push('Định dạng tệp không khớp chữ ký PDF thực tế (Magic bytes khác %PDF-).');
    }

    if (!hex.startsWith('4D5A')) {
      const textContent = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
      const textCheck = await inspectDlpText(textContent);
      if (textCheck.result?.isBlocked && textCheck.result.reasons?.length) {
        reasons.push(...textCheck.result.reasons.map((r: string) => `[Nội dung tệp] ${r}`));
      }
    }

    if (reasons.length > 0) {
      return {
        status: 403,
        data: {
          message: 'Tệp đính kèm bị CHẶN do vi phạm chính sách an toàn thông tin.',
          reasons,
        },
      };
    }

    return {
      status: 200,
      data: { message: 'Tệp đính kèm hợp lệ, an toàn để lưu hành.', filename: file.name, size: file.size }
    };
  }
}
