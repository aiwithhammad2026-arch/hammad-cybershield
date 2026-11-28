import { PageHeader } from '../../components/ui/page-header';

export function TermsPage() {
  return (
    <div>
      <PageHeader title="Acceptable Use" description="Terms for Hammad CyberShield." />
      <div className="space-y-4 text-sm text-[var(--text-muted)]">
        <p>Scan only systems you own or have written permission to test.</p>
        <p>
          Hammad CyberShield provides passive configuration checks. A clean result does not mean a site
          is secure.
        </p>
        <p>Do not use this tool for unauthorized access, exploitation, or disruption.</p>
      </div>
    </div>
  );
}
