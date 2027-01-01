// Node16 resolution rejects ESM-only declarations in a CommonJS consumer.
import { createGuard } from '@eyelevenhq/eyeguard';

const guard = createGuard();
const { maskedText, vault } = guard.mask('Email alex@example.com.');
guard.restore(maskedText, vault);
