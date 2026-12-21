<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>Secure Verification — MEIDSystem</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="kyc-body">
    <header class="kyc-header">
        <div class="container-xl d-flex align-items-center justify-content-between">
            <a class="navbar-brand brand-mark" href="/">
                <span class="brand-icon"><i class="bi bi-shield-check"></i></span>
                <span>MEID<span>System</span></span>
            </a>
            <a class="secure-link" href="/"><i class="bi bi-lock-fill"></i> Secure verification</a>
        </div>
    </header>

    <main class="kyc-main"
          data-resume-page="{{ $resumePage }}"
          data-face-attempts="{{ (int) ($profile?->face_verification_attempts ?? 0) }}"
          data-profile-status="{{ $profile?->status ?? 'started' }}">
        <div class="container-xl">
            <div class="row g-4">
                <aside class="col-lg-3">
                    <div class="step-sidebar">
                        <div class="session-label">Verification session</div>
                        <div class="session-id" id="sessionId">{{ $profile ? substr($profile->verification_session, 0, 8) . '••••' : 'Not started' }}</div>
                        <div class="kyc-progress">
                            <div class="kyc-step active" data-step="0"><b>1</b><span><strong>Create account</strong><small>Secure session</small></span></div>
                            <div class="kyc-step" data-step="1"><b>2</b><span><strong>National identity</strong><small>NIN verification</small></span></div>
                            <div class="kyc-step" data-step="2"><b>3</b><span><strong>Your details</strong><small>Personal information</small></span></div>
                            <div class="kyc-step" data-step="3"><b>4</b><span><strong>Face check</strong><small>Liveness capture</small></span></div>
                            <div class="kyc-step" data-step="4"><b>5</b><span><strong>Document</strong><small>Supporting identity</small></span></div>
                        </div>
                        <div class="protected-note"><i class="bi bi-shield-lock"></i><span><strong>Protected</strong><small>Data is encrypted</small></span></div>
                    </div>
                </aside>

                <section class="col-lg-9">
                    <div class="kyc-panel">
                        <div id="alertBox" class="alert d-none" role="alert"></div>

                        <div class="kyc-page active" data-page="0">
                            <div class="panel-heading">
                                <div class="panel-icon"><i class="bi bi-fingerprint"></i></div>
                                <div><span>Step 1 of 5</span><h1>Start secure verification</h1></div>
                            </div>
                            <p class="panel-copy">We will create a unique, encrypted session and inspect basic device integrity signals.</p>
                            <div class="security-grid">
                                <div><i class="bi bi-browser-chrome"></i><span><strong>Browser integrity</strong><small>Environment check</small></span></div>
                                <div><i class="bi bi-device-hdd"></i><span><strong>Device fingerprint</strong><small>Privacy-conscious ID</small></span></div>
                                <div><i class="bi bi-globe2"></i><span><strong>IP risk</strong><small>Proxy & VPN signals</small></span></div>
                            </div>
                            <label class="consent-box">
                                <input type="checkbox" id="startConsent" checked>
                                <span>I consent to identity and device security analysis.</span>
                            </label>
                            <button class="btn btn-next" id="startKyc">Create verification session <i class="bi bi-arrow-right"></i></button>
                        </div>

                        <div class="kyc-page" data-page="1">
                            <div class="panel-heading">
                                <div class="panel-icon"><i class="bi bi-person-vcard"></i></div>
                                <div><span>Step 2 of 5</span><h1>Verify your National Identity</h1></div>
                            </div>
                            <p class="panel-copy">Enter your 11-digit Nigerian Identification Number.</p>
                            <form id="ninForm" novalidate>
                                <label class="form-label">National Identification Number (NIN)</label>
                                <div class="nin-input"><span><i class="bi bi-123"></i></span><input name="nin" inputmode="numeric" maxlength="11" pattern="[0-9]{11}" placeholder="Enter 11-digit NIN" required></div>
                                <label class="consent-box"><input type="checkbox" name="consent" value="1" required><span>I consent to verify this NIN with the identity provider.</span></label>
                                <button class="btn btn-next" type="submit">Verify identity <i class="bi bi-arrow-right"></i></button>
                            </form>
                        </div>

                        <div class="kyc-page" data-page="2">
                            <div class="panel-heading">
                                <div class="panel-icon"><i class="bi bi-ui-checks"></i></div>
                                <div><span>Step 3 of 5</span><h1>Confirm your details</h1></div>
                            </div>
                            <form id="detailsForm" novalidate>
                                <div class="row g-3">
                                    <div class="col-md-6"><label class="form-label">Account name</label><input class="form-control" name="name" value="{{ old('name', trim(implode(' ', array_filter([$profile?->first_name, $profile?->middle_name, $profile?->last_name])))) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Email address</label><input class="form-control" type="email" name="email" value="{{ old('email', $profile?->email) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Phone number</label><input class="form-control" name="phone" id="phoneField" value="{{ old('phone', $profile?->phone) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Nationality</label><input class="form-control" name="nationality" value="{{ old('nationality', $profile?->nationality ?: 'Nigerian') }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Country of residence</label><input class="form-control" name="country" value="{{ old('country', $profile?->country ?: 'Nigeria') }}" required></div>
                                    <div class="col-md-6"><label class="form-label">State of residence</label><input class="form-control" name="residence_state" id="stateField" value="{{ old('residence_state', $profile?->residence_state) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">City</label><input class="form-control" name="city" id="cityField" value="{{ old('city', $profile?->city) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Password</label><input class="form-control" type="password" name="password" minlength="8" required></div>
                                    <div class="col-12"><label class="form-label">Residential address</label><input class="form-control" name="address" id="addressField" value="{{ old('address', $profile?->address) }}" required></div>
                                    <div class="col-md-6"><label class="form-label">Confirm password</label><input class="form-control" type="password" name="password_confirmation" required></div>
                                    <div class="col-md-6 d-flex align-items-end"><label class="consent-box mb-2"><input type="checkbox" name="terms" value="1" required><span>I accept the terms and privacy policy.</span></label></div>
                                </div>
                                <button class="btn btn-next mt-3" type="submit">Continue to face check <i class="bi bi-arrow-right"></i></button>
                            </form>
                        </div>

                        <div class="kyc-page" data-page="3">
                            <div class="panel-heading">
                                <div class="panel-icon"><i class="bi bi-camera"></i></div>
                                <div><span>Step 4 of 5</span><h1>Complete live face check</h1></div>
                            </div>
                            <div class="camera-wrap">
                                <video id="camera" autoplay muted playsinline></video>
                                <canvas id="cameraCanvas" class="d-none"></canvas>
                                <div class="camera-guide"></div>
                                <div class="camera-state" id="cameraState"><i class="bi bi-camera"></i> Live camera ready</div>
                            </div>
                            <label class="consent-box"><input type="checkbox" id="biometricConsent"><span>I consent to a live liveness recording and face comparison with the portrait returned by the NIN provider.</span></label>
                            <div class="challenge-row">
                                <span id="challengeText">Look at the camera, then slowly turn your head left and right when prompted.</span>
                                <button class="btn btn-next" id="captureSelfie" type="button">Record and compare <i class="bi bi-camera"></i></button>
                            </div>
                            <small class="d-block text-muted mt-2" id="faceAttemptsRemaining">{{ max(0, 3 - (int) ($profile?->face_verification_attempts ?? 0)) }} face/liveness attempt(s) remaining.</small>
                            <div class="face-analysis d-none" id="faceAnalysis">
                                <div class="face-analysis-title"><i class="bi bi-cpu"></i><strong>Identity analysis</strong><span id="faceAnalysisStatus">Preparing secure comparison…</span></div>
                                <div class="face-comparison">
                                    <figure><img id="livePreview" alt="Live camera capture"><figcaption>Live capture</figcaption></figure>
                                    <figure><img id="ninPhotoPreview" alt="Photo returned by the NIN provider"><figcaption>NIN provider portrait</figcaption></figure>
                                </div>
                            </div>
                        </div>

                        <div class="kyc-page" data-page="4">
                            <div class="panel-heading">
                                <div class="panel-icon"><i class="bi bi-file-earmark-check"></i></div>
                                <div><span>Step 5 of 5</span><h1>Upload a supporting document</h1></div>
                            </div>
                            <form id="documentForm">
                                <label class="upload-zone" for="documentInput">
                                    <i class="bi bi-cloud-arrow-up"></i>
                                    <strong>Upload your NIN slip PDF</strong>
                                    <span>PDF only — maximum 5 MB. Name and NIN must match your verified record.</span>
                                </label>
                                <input class="d-none" id="documentInput" type="file" name="document" accept="application/pdf,.pdf">
                                <label class="consent-box"><input type="checkbox" name="document_consent" value="1" required><span>I consent to PDF text matching and authenticity analysis. If automated authenticity analysis is unavailable, my slip will wait for admin review.</span></label>
                                <button class="btn btn-next mt-3" type="submit">Run security review <i class="bi bi-arrow-right"></i></button>
                            </form>
                        </div>

                        <div class="kyc-page" data-page="5">
                            <div class="success-state">
                                @if($profile?->status === 'blocked')
                                    <div class="success-ring"><i class="bi bi-shield-exclamation"></i></div>
                                    <span>Verification blocked</span>
                                    <h1>Administrator review required</h1>
                                    <p>Your verification is blocked. Contact support if you believe this is a mistake.</p>
                                @elseif($profile?->status === 'review' && $profile?->document_ai_status === 'flagged')
                                    <div class="success-ring"><i class="bi bi-shield-exclamation"></i></div>
                                    <span>Document flagged</span>
                                    <h1>Administrator review required</h1>
                                    <p>The authenticity analysis flagged this document. It cannot be used to activate a wallet automatically.</p>
                                @elseif($profile?->status === 'review')
                                    <div class="success-ring"><i class="bi bi-hourglass-split"></i></div>
                                    <span>Manual review pending</span>
                                    <h1>Your NIN slip is awaiting review</h1>
                                    <p>Your document contents matched, but automated authenticity analysis was unavailable or inconclusive. Wallet activation is paused until an administrator reviews it.</p>
                                @elseif($profile?->status === 'active')
                                    <div class="success-ring"><i class="bi bi-check2"></i></div>
                                    <span>Verification complete</span>
                                    <h1>Your wallet is active</h1>
                                    <p>Your identity checks passed and your wallet is active.</p>
                                @else
                                    <div class="success-ring"><i class="bi bi-check2"></i></div>
                                    <span>Verification complete</span>
                                    <h1>Your wallet is secure</h1>
                                    <p id="verificationSummary">Identity and security checks have passed. You can now activate your wallet.</p>
                                    <div class="review-notice d-none" id="reviewNotice"><i class="bi bi-hourglass-split"></i><strong>Manual review required</strong><span>Your document text matches, but an authenticity verdict is pending. Wallet activation is paused until an administrator reviews it.</span></div>
                                    <button class="btn btn-next" id="activateWallet" type="button">Activate wallet <i class="bi bi-wallet2"></i></button>
                                @endif
                            </div>
                        </div>
                    </div>
                </section>
            </div>
        </div>
    </main>
</body>
</html>
