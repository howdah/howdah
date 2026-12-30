// Every recipe, in the order of the index. The index (pages/recipes/index.astro),
// the frame of each page (layouts/Recipe.astro) and the tests read this list.
import type { DrawingName } from '../components/Drawing.astro';
export interface Recipe {
  slug: string;
  /** Page heading and link text. */
  name: string;
  /** Title and description for search engines. */
  title: string; description: string;
  /** One sentence for the index. */
  say: string;
  needs: string;
  /** What it costs when the recipe is wrong. */
  wrong: string;
  drawing: DrawingName;
  /** The guide in docs/integrations/ and the heading in it. */
  guide: 'smarter-bans' | 'testing-with-howdah' | 'incident-response' | 'monitoring'; at: string;
}
export interface Group { id: string; name: string; intro: string; drawing: DrawingName; recipes: Recipe[] }

export const groups: Group[] = [
  {
    id: 'slow-down', name: 'Slow down or ban a visitor', drawing: 'hourglass',
    intro: 'Howdah says which address sent something odd. Another tool remembers the address and reacts. The first recipe is the mildest, and two others build on it.',
    recipes: [
      { slug: 'slow-lane', name: 'The slow lane', needs: 'fail2ban and nginx', drawing: 'hourglass',
        title: 'Slow down suspicious visitors with Howdah, fail2ban and nginx',
        description: 'Use Howdah in log mode and let fail2ban put an address in a slow lane in nginx: 20 PHP requests a minute, and no login or upload. No firewall ban. With files, undo and limits.',
        say: 'After ten odd requests in ten minutes, an address can still read your site, but slowly and without login or upload.',
        wrong: 'Somebody has a slow half hour.', guide: 'smarter-bans', at: '1-the-slow-lane-fail2ban-and-nginx' },
      { slug: 'input-that-arrived', name: 'When input reached something', needs: 'fail2ban', drawing: 'door',
        title: 'Ban with fail2ban when input changed a query or a command',
        description: 'Three Howdah lines that say a visitor\'s text changed a database query or a command lead to a fail2ban ban that grows each time. When to use it, who it can hurt, how to undo it.',
        say: 'Three lines that say a visitor\'s text changed a query or a command lead to a ban that grows each time.',
        wrong: 'A person, or everyone behind one address, is locked out for ten minutes or more.', guide: 'smarter-bans', at: '2-input-that-reached-something-fail2ban' },
      { slug: 'decoy-page', name: 'A decoy page', needs: 'fail2ban and nginx', drawing: 'decoy',
        title: 'A decoy page for scanners with nginx and fail2ban',
        description: 'Answer "Not found" on a page your visitors never open, log who asks for it, and put that address in the slow lane for an hour. How to keep search engines and browsers out of it.',
        say: 'A page your visitors never open. One visit, and the address goes to the slow lane for an hour.',
        wrong: 'Somebody has a slow hour.', guide: 'smarter-bans', at: '3-a-decoy-page' },
      { slug: 'different-findings', name: 'Count different findings', needs: 'fail2ban and nginx', drawing: 'footprints',
        title: 'Count different findings per address with fail2ban',
        description: 'One form that trips one Howdah rule is probably a false alarm. Three different findings from one address are probably a scanner. How to make fail2ban see the difference.',
        say: 'One form that trips one rule is probably a false alarm. Three different findings are probably a scanner.',
        wrong: 'Somebody has two slow hours.', guide: 'smarter-bans', at: '4-count-different-findings-fail2ban' },
      { slug: 'crowdsec', name: 'Captcha or ban with CrowdSec', needs: 'CrowdSec and a bouncer that can show a captcha', drawing: 'scales',
        title: 'CrowdSec with Howdah: a captcha for a suspicion, a ban for more',
        description: 'Three CrowdSec scenarios for Howdah\'s event log: a captcha after three different findings, and a ban when a probe is followed by input that reached a query or a command.',
        say: 'A captcha for a suspicion. A ban when two signs from the same address fit together.',
        wrong: 'A captcha for an hour, or a ban for an hour or more.', guide: 'smarter-bans', at: '5-crowdsec-captcha-for-a-suspicion-ban-for-a-proof' },
    ],
  },
  {
    id: 'before-deploy', name: 'Catch problems before you deploy', drawing: 'gate',
    intro: 'Howdah can also watch your own tests. It says what your code did, which is more than the page shows.',
    recipes: [
      { slug: 'ci-gate', name: 'A gate in your build', needs: 'a test suite and a PHP with Howdah, such as the Docker image', drawing: 'gate',
        title: 'A CI gate: fail the build when PHP code does something new',
        description: 'Run your tests with Howdah loaded. The build fails when a change starts a program, calls eval or builds a query from request text in a place that is not on your list.',
        say: 'The build fails when a change makes your code start a program, or do another risky thing it did not do before.',
        wrong: 'A build stops until somebody has read one line.', guide: 'testing-with-howdah', at: 'a-ci-gate-fail-the-build-when-new-code-does-something-new' },
      { slug: 'web-scanner', name: 'A scanner that sees the inside', needs: 'Docker, OWASP ZAP and a test copy of your site', drawing: 'letter',
        title: 'Use OWASP ZAP with Howdah to see what reached your code',
        description: 'A web scanner sends odd input from outside. Howdah tells you which page let it reach a query or a command, so you know what to fix first. On a test copy, never on a live site.',
        say: 'A web scanner sends odd input. Howdah tells you on which pages it reached a query or a command.',
        wrong: 'Test data is lost. Use a copy of the site.', guide: 'testing-with-howdah', at: 'a-web-scanner-with-howdah' },
    ],
  },
  {
    id: 'know', name: 'Know when something is wrong', drawing: 'bell',
    intro: 'These recipes only read the log and tell you something. They block nobody, so a wrong alarm costs you attention and nothing else. They are a good place to start.',
    recipes: [
      { slug: 'heartbeat', name: 'A heartbeat', needs: 'jq, curl and systemd', drawing: 'drum',
        title: 'A heartbeat for Howdah: is the quiet log really quiet?',
        description: 'An empty security log can mean that nothing happened, or that the extension is gone. A small test request every five minutes tells you which.',
        say: 'A quiet log and a broken log look the same. A small test every five minutes tells them apart.',
        wrong: 'You look at a server that is fine.', guide: 'monitoring', at: 'heartbeat-proof-that-silence-is-real' },
      { slug: 'chat-messages', name: 'Messages on your phone', needs: 'jq, curl, systemd, and ntfy or a chat webhook', drawing: 'pigeon',
        title: 'Send Howdah events to ntfy or a chat channel',
        description: 'A summary of what Howdah refused or noticed, on your phone or in a chat channel. It is limited to two messages in ten minutes and safe against names chosen by an attacker.',
        say: 'A short summary in ntfy or a chat channel, and at most two messages in ten minutes.',
        wrong: 'You read a message for nothing.', guide: 'monitoring', at: 'chat-and-push-messages' },
      { slug: 'prometheus-grafana', name: 'Counters and a dashboard', needs: 'Prometheus with node_exporter, jq, and Grafana if you want the dashboard', drawing: 'ledger',
        title: 'Howdah with Prometheus and Grafana: counters, alerts, dashboard',
        description: 'Turn Howdah\'s event log into Prometheus counters with ready alerts and a Grafana dashboard. No address and no path leaves the server in a label.',
        say: 'How much is happening, and is something new happening? With ready alerts for Prometheus and a Grafana dashboard.',
        wrong: 'You look at an alert for nothing.', guide: 'monitoring', at: 'prometheus-counters-and-alerts' },
      { slug: 'vector', name: 'A copy that PHP cannot edit', needs: 'Vector and another host that takes the lines', drawing: 'saddlebags',
        title: 'Ship Howdah\'s log off the host with Vector',
        description: 'After a break-in, trust the copy of the log that the web server cannot change. One Vector file sends the lines to an archive, a few to an alert channel, and numbers without addresses to statistics.',
        say: 'Send the lines to another host, a few to an alert channel, and numbers without addresses to statistics.',
        wrong: 'Nothing happens on your site.', guide: 'monitoring', at: 'vector-one-log-three-destinations' },
    ],
  },
  {
    id: 'after', name: 'During an attack and after a break-in', drawing: 'lantern',
    intro: 'For the hour when something looks wrong. The first two only read, and never move or delete a file of your site.',
    recipes: [
      { slug: 'was-it-ours', name: 'Was this file ours?', needs: 'jq, and a list that you make at every deploy', drawing: 'seal',
        title: 'Was this PHP file ours, and was it changed?',
        description: 'Make a list of file digests at every deploy. Later, compare it with the script digests in Howdah\'s events, and see which script was yours, which was changed and which was added.',
        say: 'Compare the scripts in Howdah\'s events with a list you made at deploy time.',
        wrong: 'It only reads.', guide: 'incident-response', at: '1-was-this-file-ours-and-was-it-changed' },
      { slug: 'evidence', name: 'From one event to evidence', needs: 'jq and howdah-check', drawing: 'lantern',
        title: 'From one Howdah event to evidence and a quarantine command',
        description: 'Give a script the request ID of one event. It collects the lines around it, scans the site, finds the file, and prints the command that moves it away. A person decides whether to run it.',
        say: 'Start with one event. Get the lines around it, a scan, and the command that moves the file away. You decide.',
        wrong: 'It only reads and copies. You run the last command yourself.', guide: 'incident-response', at: '2-from-one-event-to-evidence' },
      { slug: 'shields-up', name: 'Shields up', needs: 'php-fpm, nginx, cron and howdah-check', drawing: 'shield',
        title: 'Shields up: a stricter Howdah config for a set time',
        description: 'Switch php-fpm to a stricter Howdah config that you prepared earlier, for example for 30 minutes. It checks that the switch worked and switches back, unless somebody edited the config meanwhile.',
        say: 'Switch to a stricter config for a set time. It switches back when the time is over.',
        wrong: 'Uploads stop, and honest visitors who write about SQL are refused, until it ends.', guide: 'incident-response', at: '3-shields-up' },
    ],
  },
];
export const recipes = groups.flatMap((g) => g.recipes);
