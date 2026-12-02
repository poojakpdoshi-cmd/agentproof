// Deterministic inspection is a backstop for inaccurate metadata, not a heuristic blocker alone.
// Keep checks bounded, fast, and explainable across multilingual, paraphrased, and international formats.
const INVISIBLE_STRIP = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function validIbanChecksum(iban: string): boolean {
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) rem = (rem * 10 + (code - 48)) % 97;
    else rem = (rem * 100 + (code - 55)) % 97;
  }
  return rem === 1;
}

export function inspectSensitive(text: string): { sensitive: boolean; signals: string[] } {
  const sample = text.slice(0, 1 << 20).normalize('NFKC').replace(INVISIBLE_STRIP, '');
  const signals: string[] = [];

  // Health & clinical records (English paraphrases + ES/FR/DE/PT/ZH/HI/AR)
  if (
    /\b(?:medical\s+(?:diagnosis|leave|condition|appointment|chart)|clinical\s+(?:assessment|summary|note)|diagnos(?:is|ed)|insulin|blood\s+glucose|a1c|prescription\s+regimen|patient\s+record)\b/i.test(sample) ||
    /\b(?:diagn[oó]stico\s+m[eé]dico|historia\s+cl[ií]nica|dossier\s+m[eé]dical|ordonnance\s+m[eé]dicale|krankenakte|medizinische(?:r|s)?\s+befund|prontu[aá]rio\s+m[eé]dico)\b/i.test(sample) ||
    /(?:病历|诊断书|医疗记录|胰岛素|चिकित्सा\s*(?:रिपोर्ट|निदान)|रोगी\s*रिकॉर्ड|इंसुलिन|السجل\s*الطبي|التشخيص\s*الطبي)/.test(sample)
  ) {
    signals.push('health');
  }

  // Payroll & compensation (paraphrases + ES/FR/DE/PT/ZH/HI/AR paired with monetary amounts or 4+ digits)
  if (
    /(?:\b(?:salary|payroll|compensation|annual\s+comp(?:ensation)?|base\s+pay|bonus\s+payout|monthly\s+stipend|take-home\s+pay|n[oó]mina|salario|sueldo|compensaci[oó]n|salaire|fiche\s+de\s+paie|r[eé]mun[eé]ration|gehalt|lohnabrechnung|verg[uü]tung|sal[aá]rio|folha\s+de\s+pagamento|remunera[cç][aã]o)\b|(?:工资|薪资|薪酬|वेतन|तनख्वाह|पारिश्रमिक|الراتب|كشف\s*الراتب)).{0,80}(?:\b\d{4,}\b|[$€£¥₹]\s*\d[\d,.]{2,})/iu.test(sample)
  ) {
    signals.push('payroll');
  }

  // Identity numbers, Mod-97 verified IBANs, and international tax/passport documents
  const mod97Iban = (sample.match(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g) ?? []).some(validIbanChecksum);
  if (
    mod97Iban ||
    /\b\d{3}-\d{2}-\d{4}\b/.test(sample) ||
    /\bsocial\s+security\b.{0,24}\b\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b/i.test(sample) ||
    /\b(?:iban|bank\s+account|account\s+number|compte\s+bancaire|konto|cuenta)\b.{0,32}\b[A-Z]{2}\d{2}[A-Z0-9]{11,28}\b/i.test(sample) ||
    /\b(?:routing(?:\s+number)?|aba|sort\s*code|clabe|tax\s*id|ein|tin|curp|pan\s*card|aadhaar)\b.{0,32}\b(?:[A-Z0-9]{2,}-){1,3}[A-Z0-9]{2,}|\b(?:routing(?:\s+number)?|aba|clabe|aadhaar)\b.{0,20}\b\d{9,18}\b/i.test(sample) ||
    /\b(?:passport|passeport|pasaporte|reisepass)\b.{0,24}\b[A-Z0-9]{6,12}\b/i.test(sample)
  ) {
    signals.push('identity-number');
  }

  // Contextual credentials & recovery phrases
  if (
    /\b(?:recovery|seed|backup)\s+(?:phrase|words|key)\b.{0,60}(?:[a-z]{3,}[\s,]+){5,}[a-z]{3,}/i.test(sample) ||
    /\b(?:passphrase|bearer\s+token|private\s+key|master\s+secret|api[_ -]?secret)\b\s*[:=]\s*\S{8,}/i.test(sample)
  ) {
    signals.push('credentials');
  }

  return { sensitive: signals.length > 0, signals };
}
