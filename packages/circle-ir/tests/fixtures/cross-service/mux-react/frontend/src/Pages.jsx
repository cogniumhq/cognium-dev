import { useEffect, useState } from 'react';
import api from './api';

export default function Pages() {
  const [pages, setDocs] = useState([]);
  const [notice, setNotice] = useState(null);
  const [drafts, setDrafts] = useState([]);

  useEffect(() => {
    api.get('/pages').then(res => setDocs(res.data));
    api.get('/notice').then(res => setNotice(res.data));
    api.get('/drafts').then(res => setDrafts(res.data));
  }, []);

  return (
    <main>
      {notice && <div className="notice" dangerouslySetInnerHTML={{ __html: notice.text }} />}
      {pages.map(page => (
        <article key={page.id}>
          <h2>{page.title}</h2>
          <span dangerouslySetInnerHTML={{ __html: String(page.views) }} />
          <div dangerouslySetInnerHTML={{ __html: page.bodyMarkup }} />
        </article>
      ))}
      {drafts.map(d => (
        <div key={d.id} dangerouslySetInnerHTML={{ __html: d.bodyMarkup }} />
      ))}
    </main>
  );
}
