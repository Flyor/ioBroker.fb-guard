import { createHash } from 'node:crypto';

/** Second within the sending hour. Fixed per installation, so a restart cannot pick a later time on the same day. */
export function summaryOffset(seed: string): number {
    return createHash('sha256').update(seed).digest().readUInt32BE(0) % 3600;
}

/**
 * Next time for the overview, between 9:00 and 10:00 local time.
 *
 * @param mode daily, or weekly on Mondays
 * @param offset second within the hour, see summaryOffset
 * @param now current time
 * @param sentToday true right after sending: the next one is due on a later day
 */
export function nextSummary(mode: 'daily' | 'weekly', offset: number, now: Date, sentToday: boolean): Date {
    const next = new Date(now);
    next.setHours(9, 0, offset, 0);
    if (sentToday || next <= now) {
        next.setDate(next.getDate() + 1);
    }
    while (mode === 'weekly' && next.getDay() !== 1) {
        next.setDate(next.getDate() + 1);
    }
    return next;
}
