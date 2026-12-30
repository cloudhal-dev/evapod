import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';

const group = (label, directory, collapsed = false) => ({
  label,
  collapsed,
  items: [{ autogenerate: { directory } }],
});

export default defineConfig({
  site: 'https://evapod.cloudhal.dev',
  trailingSlash: 'always',
  // "--hours" and quotes stay as they were written: people copy them.
  markdown: { smartypants: false },
  integrations: [
    starlight({
      title: 'evapod',
      description: 'Put a web server that runs on your own machine on a public host name, without opening a port at home.',
      logo: { src: './src/assets/mark.svg', alt: '' },
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/cloudhal-dev/evapod' }],
      customCss: ['./src/styles/site.css'],
      sidebar: [
        group('Start', 'start'),
        group('Guides', 'guides'),
        group('Evidence', 'evidence'),
        group('Proposals (RFCs)', 'rfcs'),
        group('Decisions (ADRs)', 'adr'),
        group('Project', 'project'),
      ],
    }),
  ],
});
