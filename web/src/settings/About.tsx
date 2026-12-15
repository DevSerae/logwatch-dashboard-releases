import { Link } from 'react-router';
import { Button } from '@fluentui/react-components';
import { ShieldRegular } from '@fluentui/react-icons';
import { can, useStore } from '../store';
import { Logo } from '../components/Logo';
import { EditSettings } from '../tabs/features/Features';
import { Group, Row } from './ui';
import { KeyList } from '../components/Keys';

export function About() {
  const version = useStore((s) => s.version);
  const title = useStore((s) => s.title);
  const host = useStore((s) => s.hostLabel);
  const admin = can.admin();

  return (
    <>
      <div className="about-hero">
        <Logo size={56} />
        <div>
          <div className="about-n">{title}</div>
          <div className="muted">Logwatch {version}{host ? ` · ${host}` : ''}</div>
        </div>
      </div>
      <Group title="This board">
        <Row label="Version" hint="Updates, rollback and restart are under Settings › Updates.">{admin ? <Link className="lnk" to="/settings/updates">{version}</Link> : version}</Row>
        {admin && <Row label="Server settings" hint="Modules, addresses, keys and access: opens the installer in edit mode.">
          <EditSettings />
        </Row>}
        <Row label="Safe mode" hint="Loads the board without themes and extensions, for when one breaks the page.">
          <Button icon={<ShieldRegular />} onClick={() => { location.href = '/?safe=1'; }}>Open in safe mode</Button>
        </Row>
      </Group>
      <Group title="Keyboard shortcuts">
        <KeyList />
      </Group>
      <Group title="Family">
        <div className="set-note">Logwatch shares its look, themes and extensions with Synapse. Add-ons made for both apps install in either one (the manifest's <code>apps</code> field).</div>
      </Group>
    </>
  );
}
