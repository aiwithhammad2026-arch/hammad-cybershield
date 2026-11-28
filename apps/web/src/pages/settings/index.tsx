import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function SettingsPage() {
  return (
    <div>
      <PageHeader title="Settings" description="Profile, appearance, and account preferences." />
      <div className="space-y-4">
        <PhasePlaceholder phase="Phase 4/9" title="Profile, security, and account management" />
      </div>
    </div>
  );
}
