import QRCode from 'qrcode';

const main = document.querySelector('.kyc-main');

document.querySelectorAll('[data-totp-uri]').forEach((canvas) => {
    QRCode.toCanvas(canvas, canvas.dataset.totpUri, {
        width: 200,
        margin: 2,
        errorCorrectionLevel: 'M',
        color: { dark: '#091310', light: '#ffffff' }
    }).catch(() => {
        const note = document.createElement('span');
        note.className = 'text-danger small';
        note.textContent = 'QR code could not be generated. Use the setup key instead.';
        canvas.after(note);
    });
});

async function deviceFingerprint() {
    const source = [
        navigator.userAgent,
        navigator.language,
        `${screen.width}x${screen.height}`,
        Intl.DateTimeFormat().resolvedOptions().timeZone,
        navigator.hardwareConcurrency || '',
        navigator.platform
    ].join('|');
    const subtle = globalThis.crypto?.subtle;

    if (typeof subtle?.digest !== 'function' || typeof TextEncoder === 'undefined') {
        return source.slice(0, 128);
    }

    const digest = await subtle.digest('SHA-256', new TextEncoder().encode(source));
    return Array.from(new Uint8Array(digest)).map(b=>b.toString(16).padStart(2,'0')).join('');
}

function showAlert(message, type='danger') {
    const box=document.getElementById('alertBox');
    if(!box)return;
    box.className=`alert alert-${type}`;
    box.textContent=message;
    box.classList.remove('d-none');
}

function goPage(index) {
    document.querySelectorAll('.kyc-page').forEach(p=>p.classList.remove('active'));
    document.querySelector(`[data-page="${index}"]`)?.classList.add('active');
    document.querySelectorAll('.kyc-step').forEach((s,i)=>{
        s.classList.toggle('active',i===index);
        s.classList.toggle('done',i<index);
    });
    document.getElementById('alertBox')?.classList.add('d-none');
}

async function postJson(url, body) {
    const response=await fetch(url,{
        method:'POST',
        headers:{'Content-Type':'application/json','X-CSRF-TOKEN':document.querySelector('meta[name="csrf-token"]')?.content||''},
        body:JSON.stringify(body)
    });
    const result=await response.json();
    if(!response.ok||result.ok===false) throw new Error(result.message||'Request failed');
    return result;
}

document.getElementById('startKyc')?.addEventListener('click',async()=>{
    const button=document.getElementById('startKyc');
    button.disabled=true;
    try{
        const result=await postJson('/kyc/start',{device_fingerprint:await deviceFingerprint()});
        document.getElementById('sessionId').textContent=result.session_id.slice(0,8)+'••••';
        goPage(1);
    }catch(error){showAlert(error.message)}finally{button.disabled=false}
});

document.getElementById('ninForm')?.addEventListener('submit',async(event)=>{
    event.preventDefault();
    const form=event.currentTarget;
    if(!form.checkValidity()){form.reportValidity();return}
    const button=form.querySelector('button');
    button.disabled=true;
    try{
        const result=await postJson('/kyc/nin',Object.fromEntries(new FormData(form)));
        const identity=result.identity||{};
        document.querySelector('[name="name"]').value=[identity.first_name,identity.middle_name,identity.last_name].filter(Boolean).join(' ');
        document.querySelector('[name="phone"]').value=identity.phone||'';
        document.querySelector('[name="country"]').value=identity.country||'Nigeria';
        document.querySelector('[name="nationality"]').value=identity.nationality||'Nigerian';
        document.querySelector('[name="residence_state"]').value=identity.residence_state||'';
        document.querySelector('[name="city"]').value=identity.city||'';
        document.querySelector('[name="address"]').value=identity.address||'';
        goPage(2);
    }catch(error){showAlert(error.message)}finally{button.disabled=false}
});

document.getElementById('detailsForm')?.addEventListener('submit',async(event)=>{
    event.preventDefault();
    const form=event.currentTarget;
    if(!form.checkValidity()){form.reportValidity();return}
    const button=form.querySelector('button');
    button.disabled=true;
    try{
        await postJson('/kyc/details',Object.fromEntries(new FormData(form)));
        goPage(3);
        await startCamera();
    }catch(error){showAlert(error.message)}finally{button.disabled=false}
});

let cameraStream=null;
async function startCamera(){
    const video=document.getElementById('camera');
    try{
        cameraStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'user',width:{ideal:1280}},audio:false});
        video.srcObject=cameraStream;
    }catch(error){
        showAlert('Camera access is required for liveness verification.');
    }
}

function stopCamera(){
    cameraStream?.getTracks().forEach(track=>track.stop());
    cameraStream=null;
    const video=document.getElementById('camera');
    if(video)video.srcObject=null;
}

function canvasBlob(canvas,type='image/jpeg',quality=.9){
    return new Promise((resolve,reject)=>{
        canvas.toBlob(blob=>blob?resolve(blob):reject(new Error('Could not capture a camera frame.')),type,quality);
    });
}

function recordLivenessClip(stream){
    return new Promise((resolve,reject)=>{
        if(!window.MediaRecorder){reject(new Error('This browser cannot record the live liveness challenge.'));return}
        const mimeType=MediaRecorder.isTypeSupported('video/webm;codecs=vp8')?'video/webm;codecs=vp8':'video/webm';
        let recorder;
        try{recorder=new MediaRecorder(stream,{mimeType})}catch(error){reject(new Error('The live liveness recording is not supported on this device.'));return}
        const chunks=[];
        recorder.addEventListener('dataavailable',event=>{if(event.data.size)chunks.push(event.data)});
        recorder.addEventListener('error',()=>reject(new Error('The live camera recording failed.')));
        recorder.addEventListener('stop',()=>{
            const clip=new Blob(chunks,{type:recorder.mimeType||'video/webm'});
            if(clip.size<1024){reject(new Error('The camera recording was too short. Please try again.'));return}
            resolve(clip);
        },{once:true});
        recorder.start(250);
        document.getElementById('challengeText').textContent='Recording: slowly turn your head left, then right…';
        window.setTimeout(()=>{if(recorder.state==='recording')recorder.stop()},5000);
    });
}

document.getElementById('captureSelfie')?.addEventListener('click',async()=>{
    if(main?.dataset.profileStatus==='blocked'){
        showAlert('This verification session is blocked. Contact support or an administrator.');
        return;
    }
    const video=document.getElementById('camera');
    if(!document.getElementById('biometricConsent').checked){
        showAlert('Consent to the live face and liveness analysis before continuing.');
        return;
    }
    if(!video.srcObject){await startCamera();return}
    const canvas=document.getElementById('cameraCanvas');
    canvas.width=video.videoWidth||640;
    canvas.height=video.videoHeight||480;
    canvas.getContext('2d').drawImage(video,0,0,canvas.width,canvas.height);
    const button=document.getElementById('captureSelfie');
    button.disabled=true;
    const analysis=document.getElementById('faceAnalysis');
    const analysisStatus=document.getElementById('faceAnalysisStatus');
    analysis.classList.remove('d-none');
    analysisStatus.textContent='Comparing your live capture with your NIN portrait and checking liveness…';
    const livePreview=document.getElementById('livePreview');
    const ninPreview=document.getElementById('ninPhotoPreview');
    const previousPreview=livePreview.dataset.objectUrl;
    if(previousPreview)URL.revokeObjectURL(previousPreview);
    let attemptBlocked=false;
    try{
        const selfieBlob=await canvasBlob(canvas);
        const previewUrl=URL.createObjectURL(selfieBlob);
        livePreview.src=previewUrl;
        livePreview.dataset.objectUrl=previewUrl;
        ninPreview.src='/kyc/nin-photo?fresh='+Date.now();
        const livenessBlob=await recordLivenessClip(cameraStream);
        const formData=new FormData();
        formData.append('selfie',selfieBlob,'selfie.jpg');
        formData.append('liveness_video',livenessBlob,'liveness.webm');
        formData.append('challenge','head_turn');
        formData.append('biometric_consent','1');
        const response=await fetch('/kyc/selfie',{
            method:'POST',
            headers:{'X-CSRF-TOKEN':document.querySelector('meta[name="csrf-token"]').content},
            body:formData
        });
        const result=await response.json();
        const remaining=result.attempts_remaining;
        if(Number.isInteger(remaining)){
            document.getElementById('faceAttemptsRemaining').textContent=`${remaining} face/liveness attempt(s) remaining.`;
        }
        if(result.blocked){
            attemptBlocked=true;
            document.getElementById('challengeText').textContent='You have used all face/liveness attempts. An administrator must review your session.';
            document.getElementById('faceAttemptsRemaining').textContent='No face/liveness attempts remaining.';
            button.disabled=true;
            stopCamera();
        }
        if(!response.ok||!result.ok){
            analysisStatus.textContent=result.similarity!==undefined
                ?`Match score ${result.similarity}%. ${result.message||'Verification did not pass.'}`
                :result.message||'Analysis is unavailable.';
            throw new Error(result.message||'Face and liveness verification failed.');
        }
        analysisStatus.textContent=`Liveness passed · Face match ${result.similarity}%`;
        analysis.classList.add('analysis-passed');
        stopCamera();
        goPage(4);
    }catch(error){
        analysis.classList.remove('analysis-passed');
        showAlert(error.message);
    }finally{
        button.disabled=attemptBlocked;
        if(!attemptBlocked){
            document.getElementById('challengeText').textContent='Look at the camera, then slowly turn your head left and right when prompted.';
        }
    }
});

document.getElementById('documentInput')?.addEventListener('change',(event)=>{
    const label=document.querySelector('.upload-zone');
    if(event.target.files[0]) label.querySelector('strong').textContent=event.target.files[0].name;
});

document.getElementById('documentForm')?.addEventListener('submit',async(event)=>{
    event.preventDefault();
    const file=document.getElementById('documentInput').files[0];
    if(!file){showAlert('Choose a supporting document first.');return}
    const formData=new FormData();
    formData.append('document',file);
    formData.append('consent',event.currentTarget.querySelector('[name="document_consent"]').checked?'1':'0');
    const button=event.currentTarget.querySelector('button');
    button.disabled=true;
    try{
        const response=await fetch('/kyc/document',{method:'POST',headers:{'X-CSRF-TOKEN':document.querySelector('meta[name="csrf-token"]').content},body:formData});
        const result=await response.json();
        if(!response.ok||!result.ok)throw new Error(result.message||'Document upload failed');
        if(result.requires_review){
            document.querySelector('.success-state > span').textContent='Manual review pending';
            document.querySelector('.success-state h1').textContent='Your NIN slip is awaiting review';
            document.getElementById('verificationSummary').textContent=result.message||'The NIN slip matches your details.';
            document.getElementById('reviewNotice').classList.remove('d-none');
            document.getElementById('activateWallet').classList.add('d-none');
        }else{
            document.getElementById('verificationSummary').textContent=result.message||'Identity and security checks have passed. You can now activate your wallet.';
        }
        goPage(5);
    }catch(error){showAlert(error.message)}finally{button.disabled=false}
});

document.getElementById('activateWallet')?.addEventListener('click',async()=>{
    try{
        const result=await postJson('/kyc/activate', {});
        showAlert(result.message,'success');
        document.querySelector('.success-state p').textContent='Wallet activated. You can now use MEIDSystem securely.';
        document.getElementById('activateWallet').disabled=true;
    }catch(error){showAlert(error.message)}
});

const resumePage=Number(main?.dataset.resumePage||0);
const captureButton=document.getElementById('captureSelfie');
if(main?.dataset.profileStatus==='blocked'||Number(main?.dataset.faceAttempts||0)>=3){
    if(captureButton)captureButton.disabled=true;
    const attemptsNote=document.getElementById('faceAttemptsRemaining');
    if(attemptsNote)attemptsNote.textContent='No face/liveness attempts remaining.';
    const challengeText=document.getElementById('challengeText');
    if(challengeText)challengeText.textContent='All face/liveness attempts are used. Contact support or an administrator to reset your session.';
}
if(resumePage>0){
    goPage(resumePage);
    if(resumePage===3&&main?.dataset.profileStatus!=='blocked')startCamera();
}
