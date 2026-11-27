import { Link } from 'react-router';
import { PageHeader } from '../../components/ui/page-header';
import { Button } from '../../components/ui/button';

export function NotFoundPage() {
  return (
    <div>
      <PageHeader title="Page not found" description="The page you requested does not exist." />
      <Link to="/dashboard"><Button variant="secondary">Go to dashboard</Button></Link>
    </div>
  );
}
