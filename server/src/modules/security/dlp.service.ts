export interface DlpInspectionResult {
  isBlocked: boolean;
  violationCount: number;
  reasons: string[];
}

export class DlpService {
  // Regex nhận diện Căn cước công dân (12 chữ số)
  private static readonly CCCD_REGEX = /(?:\D|^)(0\d{11})(?:\D|$)/g;

  // Regex nhận diện thẻ thanh toán Visa / Mastercard sơ bộ
  private static readonly CREDIT_CARD_REGEX = /\b(?:\d[ -]*?){13,16}\b/g;

  // Danh mục từ khóa bí mật / bảo mật mặc định
  private static readonly DEFAULT_SENSITIVE_KEYWORDS = [
    'CONFIDENTIAL',
    'TOP SECRET',
    'BẢO MẬT',
    'TÀI LIỆU MẬT',
    'TUYỆT MẬT',
    'BẢNG LƯƠNG',
  ];

  /**
   * Thuật toán Luhn kiểm tra tính hợp lệ của số thẻ tín dụng
   */
  private static checkLuhn(cardNumStr: string): boolean {
    const cleanNum = cardNumStr.replace(/\D/g, '');
    if (cleanNum.length < 13 || cleanNum.length > 19) return false;
    if (/^(\d)\1+$/.test(cleanNum)) return false;
    if (!/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})$/.test(cleanNum)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = cleanNum.length - 1; i >= 0; i--) {
      let digit = parseInt(cleanNum.charAt(i), 10);
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  private static readonly WORD_TO_DIGIT: Record<string, string> = {
    khong: '0', ko: '0', k: '0', mot: '1', hai: '2', ba: '3', bon: '4', tu: '4',
    nam: '5', lam: '5', nham: '5', sau: '6', bay: '7', tam: '8', chin: '9', chim: '9', chinh: '9',
    zero: '0', one: '1', two: '2', three: '3', four: '4',
    five: '5', six: '6', seven: '7', eight: '8', nine: '9',
  };

  private static normalizeSpokenNumbers(text: string): string {
    const noAccent = text
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/đ/g, 'd');
    const tokens = noAccent.split(/[^a-z0-9]+/).filter(Boolean);
    let out = '';
    for (const t of tokens) {
      const collapsed = t.replace(/(.)\1+/g, '$1');
      if (this.WORD_TO_DIGIT[collapsed]) out += this.WORD_TO_DIGIT[collapsed];
      else if (/^\d+$/.test(t)) out += t;
      else out += ' ';
    }
    return `${text} ${out}`;
  }

  /**
   * Quét nội dung văn bản (Email subject/body, tin nhắn chat)
   */
  // HT.1 [Service] Kiểm tra nội dung văn bản nhạy cảm (CCCD, thẻ, từ khóa, số viết bằng chữ) | dùng cho M2, M3, M4
  public static inspectText(text: string, customKeywords?: string[]): DlpInspectionResult {
    const reasons: string[] = [];

    if (!text || text.trim() === '') {
      return { isBlocked: false, violationCount: 0, reasons: [] };
    }

    const normalizedText = this.normalizeSpokenNumbers(text);

    // 1. Quét Căn cước công dân (12 số, mã tỉnh 001-096, loại bỏ dãy số lặp)
    const cccdMatches = [...normalizedText.matchAll(this.CCCD_REGEX)]
      .map((m) => m[1])
      .filter((cccd) => {
        if (/^(\d)\1{11}$/.test(cccd)) return false;
        const province = parseInt(cccd.slice(0, 3), 10);
        return province >= 1 && province <= 96;
      });
    if (cccdMatches.length > 0) {
      reasons.push(`Phát hiện ${cccdMatches.length} số Căn cước công dân (CCCD) nhạy cảm.`);
    }

    // 2. Quét Số thẻ ngân hàng (Regex + Luhn algorithm)
    const cardMatches = normalizedText.match(this.CREDIT_CARD_REGEX) || [];
    let validCardCount = 0;
    for (const match of cardMatches) {
      if (this.checkLuhn(match)) {
        validCardCount++;
      }
    }
    if (validCardCount > 0) {
      reasons.push(`Phát hiện ${validCardCount} số thẻ ngân hàng (Visa/Mastercard) hợp lệ.`);
    }

    // 3. Quét Từ khóa nhạy cảm (hỗ trợ cả có dấu và không dấu)
    const keywords = customKeywords || this.DEFAULT_SENSITIVE_KEYWORDS;
    const stripAccents = (s: string) =>
      s
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/đ/g, 'd');
    const normalizedKeywordsText = stripAccents(text);
    for (const kw of keywords) {
      if (normalizedKeywordsText.includes(stripAccents(kw))) {
        reasons.push(`Phát hiện từ khóa cấm/nhạy cảm: "${kw}".`);
      }
    }

    return {
      isBlocked: reasons.length > 0,
      violationCount: reasons.length,
      reasons,
    };
  }

  /**
   * Kiểm tra tệp tin dựa trên Magic Bytes / File Signature
   * Ngăn chặn việc đổi đuôi file độc hại (.exe -> .pdf)
   */
  // M4.04 [Service] Kiểm tra chữ ký nhị phân Magic Bytes và quét nội dung text bên trong tệp
  public static inspectFileBuffer(
    buffer: Buffer,
    declaredFilename: string
  ): DlpInspectionResult {
    const reasons: string[] = [];
    const hexHeader = buffer.subarray(0, 8).toString('hex').toLowerCase();
    const ext = declaredFilename.split('.').pop()?.toLowerCase() || '';

    // 1. Nhận diện file thực thi Windows PE / DOS (.exe, .dll, .sys)
    // Magic Bytes: 4D 5A (MZ)
    const isExecutable = hexHeader.startsWith('4d5a');

    if (isExecutable) {
      reasons.push(
        `CẢNH BÁO NGUY HIỂM: Tệp chứa mã thực thi nhị phân PE/EXE (Magic bytes: 4D 5A).`
      );
      if (ext !== 'exe') {
        reasons.push(
          `Phát hiện hành vi giả mạo đuôi tệp: Khai báo là .${ext} nhưng thực chất là tệp thực thi độc hại.`
        );
      }
    }

    // 2. Kiểm tra tính xác thực của file PDF (phải bắt đầu bằng %PDF- = 25 50 44 46)
    if (ext === 'pdf' && !hexHeader.startsWith('25504446')) {
      reasons.push(
        `Định dạng tệp không khớp chữ ký PDF thực tế (Magic bytes khác %PDF-).`
      );
    }

    // 3. Quét nội dung văn bản đọc được bên trong tệp (txt, csv, json, pdf text stream...)
    if (!isExecutable) {
      const extractedText = buffer.toString('utf8').replace(/[^\x20-\x7E\u00C0-\u1EF9\s]/g, ' ');
      const contentCheck = this.inspectText(extractedText);
      if (contentCheck.isBlocked) {
        reasons.push(...contentCheck.reasons.map((r) => `[Nội dung tệp] ${r}`));
      }
    }

    return {
      isBlocked: reasons.length > 0,
      violationCount: reasons.length,
      reasons,
    };
  }
}
