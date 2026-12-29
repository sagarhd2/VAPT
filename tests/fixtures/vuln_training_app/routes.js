const { exec } = require('child_process');

function registerTrainingRoutes(router) {
  router.get('/diag', (req, res) => {
    const host = req.query.host || '127.0.0.1';
    exec(`echo checking ${host}`, (_err, stdout) => {
      res.send(`<div>Result: ${req.query.note || ''} ${stdout}</div>`);
    });
  });

  router.get('/safe-note', (req, res) => {
    const raw = String(req.query.note || '');
    const safe = raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.send(`<div>Note: ${safe}</div>`);
  });

  router.get('/boom', (_req, res) => {
    try {
      throw new Error('Training demo error');
    } catch (err) {
      res.status(500).send(err.stack);
    }
  });
}

module.exports = { registerTrainingRoutes };
