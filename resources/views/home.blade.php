<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>MEIDSystem — Secure Digital Identity</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="home-body">
    <nav class="navbar navbar-expand-lg nav-shell">
        <div class="container-xl">
            <a class="navbar-brand brand-mark" href="/">
                <span class="brand-icon"><i class="bi bi-shield-check"></i></span>
                <span>MEID<span>System</span></span>
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#nav">
                <i class="bi bi-list"></i>
            </button>
            <div class="collapse navbar-collapse" id="nav">
                <div class="navbar-nav ms-auto align-items-lg-center gap-lg-4">
                    <a class="nav-link active" href="/">Home</a>
                    <a class="nav-link" href="#security">Security</a>
                    <a class="nav-link" href="#how">How it works</a>
                    <a class="nav-link" href="/login">Sign in</a>
                    <a class="btn btn-nav" href="/kyc">Start verification <i class="bi bi-arrow-up-right"></i></a>
                </div>
            </div>
        </div>
    </nav>

    <main>
        <section class="hero">
            <div class="orb orb-one"></div>
            <div class="orb orb-two"></div>
            <div class="container-xl position-relative">
                <div class="row align-items-center min-vh-hero">
                    <div class="col-lg-7">
                        <div class="eyebrow"><span></span> Identity protection redefined</div>
                        <h1>One identity.<br><em>Everywhere you belong.</em></h1>
                        <p class="hero-copy">Create a trusted digital wallet with NIN verification, live face matching, and intelligent fraud protection built into every step.</p>
                        <div class="d-flex flex-wrap gap-3 align-items-center">
                            <a class="btn btn-primary-cta" href="/kyc">Create secure account <i class="bi bi-arrow-right"></i></a>
                            <a class="text-link" href="#how"><i class="bi bi-play-circle"></i> See how it works</a>
                        </div>
                        <div class="trust-row">
                            <div><strong>256-bit</strong><span>Encrypted identity</span></div>
                            <div><strong>&lt; 3 min</strong><span>Average verification</span></div>
                            <div><strong>24/7</strong><span>Fraud monitoring</span></div>
                        </div>
                    </div>
                    <div class="col-lg-5 d-none d-lg-block">
                        <div class="identity-card">
                            <div class="card-grid"></div>
                            <div class="scan-line"></div>
                            <div class="face-ring">
                                <i class="bi bi-person-bounding-box"></i>
                            </div>
                            <div class="verified-pill"><i class="bi bi-check-circle-fill"></i> Identity verified</div>
                            <div class="identity-meta">
                                <span>MEID ID</span>
                                <strong>NG-••••-2847</strong>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <section class="features" id="security">
            <div class="container-xl">
                <div class="section-heading">
                    <div class="eyebrow"><span></span> Trust infrastructure</div>
                    <h2>Security at every layer</h2>
                </div>
                <div class="row g-4">
                    <div class="col-md-4">
                        <article class="feature-card">
                            <div class="feature-icon"><i class="bi bi-person-vcard"></i></div>
                            <span>01</span>
                            <h3>NIN intelligence</h3>
                            <p>Verified national identity data with duplicate account prevention.</p>
                        </article>
                    </div>
                    <div class="col-md-4">
                        <article class="feature-card">
                            <div class="feature-icon"><i class="bi bi-camera"></i></div>
                            <span>02</span>
                            <h3>Biometric liveness</h3>
                            <p>Camera challenges confirm that a real person is present.</p>
                        </article>
                    </div>
                    <div class="col-md-4">
                        <article class="feature-card">
                            <div class="feature-icon"><i class="bi bi-cpu"></i></div>
                            <span>03</span>
                            <h3>Fraud engine</h3>
                            <p>Device, session, velocity, and automation risk analysis.</p>
                        </article>
                    </div>
                </div>
            </div>
        </section>

        <section class="how-section" id="how">
            <div class="container-xl">
                <div class="section-heading text-center">
                    <div class="eyebrow justify-content-center"><span></span> Simple and secure</div>
                    <h2>Verified in minutes</h2>
                </div>
                <div class="steps">
                    <div><b>1</b><strong>Enter NIN</strong><span>Confirm national identity</span></div>
                    <i class="bi bi-chevron-right"></i>
                    <div><b>2</b><strong>Complete details</strong><span>Review your profile</span></div>
                    <i class="bi bi-chevron-right"></i>
                    <div><b>3</b><strong>Live capture</strong><span>Complete liveness check</span></div>
                    <i class="bi bi-chevron-right"></i>
                    <div><b>4</b><strong>Activate wallet</strong><span>Start securely</span></div>
                </div>
            </div>
        </section>
    </main>
</body>
</html>
