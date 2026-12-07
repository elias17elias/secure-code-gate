function cors(options) {
  return options;
}

// ok: javascript.security.insecure-cors
app.use(cors({ origin: true, credentials: true }));
