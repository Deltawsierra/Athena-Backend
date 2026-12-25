// What the Pentest page sends to POST /api/pentest/scan/.
//
// A scan runs under a recorded engagement that names the authorised scope and testing
// window. The backend refuses a launch that names none, or one that does not cover the
// target (403), so the page asks for the engagement and sends its id. Whether the
// engagement authorises the scan is the backend's to decide: every engagement the
// account may see is offered, with its status, and none is chosen for the operator.

/** What the page's form holds, as it was typed. */
export interface ScanForm {
  url: string;
  consent: boolean;
  scanType: string;
  maxPages: string;
  recipientEmail: string;
  engagementId: string;
}

export type ScanRequest =
  | { ok: true; request: Record<string, unknown> }
  | { ok: false; problem: string };

/** One engagement as the page offers it. */
export interface EngagementOption {
  id: number;
  label: string;
}

/** The engagements GET /api/pentest/engagements/ answered with, each with its status.
 * An entry with no id a launch could name is left out. */
export function engagementsFrom(data: unknown): EngagementOption[] {
  if (!Array.isArray(data)) return [];
  return data.flatMap((entry) => {
    const row = entry !== null && typeof entry === "object" ? (entry as Record<string, unknown>) : {};
    if (typeof row.id !== "number" || !Number.isSafeInteger(row.id) || row.id < 1) return [];
    const name = typeof row.name === "string" && row.name.trim() ? row.name : `Engagement ${row.id}`;
    const status = typeof row.status === "string" && row.status ? row.status : "status not given";
    return [{ id: row.id, label: `${name} (${status})` }];
  });
}

/** The launch the form asks for, or what is missing from it. */
export function scanRequest(form: ScanForm): ScanRequest {
  if (!form.url.trim()) return { ok: false, problem: "Please enter a target URL." };
  if (!form.consent) return { ok: false, problem: "You must consent to non-destructive testing." };
  if (!/^[1-9][0-9]*$/.test(form.engagementId)) {
    return { ok: false, problem: "Choose the engagement that authorises this scan." };
  }
  return {
    ok: true,
    request: {
      url: form.url,
      consent: true,
      scan_type: form.scanType,
      max_pages: parseInt(form.maxPages) || 3,
      recipient_email: form.recipientEmail || undefined,
      engagement_id: Number(form.engagementId),
    },
  };
}
