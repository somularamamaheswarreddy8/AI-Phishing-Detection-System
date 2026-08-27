console.log('LLAMA Intelligence UI v3.2 Loaded');

/* =============================================
   DYNAMIC COLOR THEMING
   ============================================= */
let tubesApp = null;
let currentTubeColors = ['#6958d5', '#f967fb', '#53bc28'];

function hexToRgb(hex) {
    const r = parseInt(hex.slice(1,3),16);
    const g = parseInt(hex.slice(3,5),16);
    const b = parseInt(hex.slice(5,7),16);
    return {r,g,b};
}

function updateThemeFromColors(primary, accent) {
    const root = document.documentElement;
    root.style.setProperty('--accent-green', primary);
    root.style.setProperty('--accent-yellow', accent);
}

/* =============================================
   FEATURE EXPLANATIONS DATA
   ============================================= */
const FEATURE_EXPLANATIONS = {
    // URL Features
    "URL Complexity": "Measures the total length of the URL. Malicious links are often very long to hide the real domain or include complex parameters.",
    "HTTPS Encryption": "Checks if the site uses a secure SSL/TLS certificate. Phishing sites often use HTTP or free SSL certificates to appear legitimate.",
    "@ Symbol Hook": "The '@' symbol can be used to trick browsers into ignoring the actual domain and redirecting to what follows the symbol.",
    "Raw IP Access": "Legitimate companies use domain names (e.g., google.com). Malicious actors often use raw IP addresses to bypass domain blacklists.",
    "Subdomain Level": "Counts the number of subdomains. Attackers use multiple subdomains (e.g., login.verify.secure.com) to impersonate trusted sites.",
    "Untrusted TLD": "Checks if the domain uses a suspicious Top-Level Domain (like .xyz, .tk, .ml) which are cheap and frequently used for attacks.",
    "Threat Keywords": "Scans for words like 'login', 'verify', 'update', or 'banking' which are common in phishing attacks.",
    "Special Char Density": "High number of special characters (like ?, &, =) can indicate complex redirect chains or obfuscated scripts.",
    "URL Shortener": "Services like bit.ly can hide the final destination of a link, making it harder to verify before clicking.",
    "Directory Depth": "Measures how many folders deep the URL goes. Phishers often hide malicious pages deep within a directory structure.",

    // Email Features
    "Urgency Language": "Detects words that create a false sense of panic, like 'immediate action required' or 'account suspended'.",
    "Prize/Lottery": "Identifies language promising free gifts, rewards, or lottery wins to lure users into clicking.",
    "Suspicious Links": "Counts the number of links in the email body. A high number of links or links to unknown domains is a major red flag.",
    "Excessive Caps": "Overuse of CAPITAL LETTERS is a common tactic to grab attention and create a sense of urgency or alarm.",

    // SMS Features
    "Shortened URL": "Detects links from shortening services (like bit.ly) which are commonly used in SMS attacks to hide malicious URLs.",
    "Urgency/Threat": "Identifies threatening language or urgent demands designed to make the user act without thinking.",
    "Prize/Win Language": "Flags messages claiming you've won a prize or been selected for a special offer.",
    "Contains Link": "Checks if the message contains any web links. Most legitimate SMS messages from banks or services do not include clickable links."
};

function showFeatureExplanation(feature, event) {
    event.stopPropagation();
    
    // Remove any existing tooltips
    document.querySelectorAll('.feature-tooltip').forEach(el => el.remove());

    const explanation = FEATURE_EXPLANATIONS[feature] || "No explanation available for this feature.";
    
    const tooltip = document.createElement('div');
    tooltip.className = 'feature-tooltip';
    tooltip.innerHTML = `
        <div class="close-tip">✕</div>
        <h4>${feature}</h4>
        <p>${explanation}</p>
    `;

    document.body.appendChild(tooltip);

    // Position the tooltip near the eye icon
    const rect = event.target.getBoundingClientRect();
    tooltip.style.left = (rect.left - 260) + 'px'; // Show to the left
    tooltip.style.top = (rect.top - 20) + 'px';

    if (rect.left < 300) { // If too close to left, show to the right
        tooltip.style.left = (rect.right + 10) + 'px';
    }

    setTimeout(() => tooltip.classList.add('active'), 10);

    // Close on click of X
    tooltip.querySelector('.close-tip').onclick = () => {
        tooltip.classList.remove('active');
        setTimeout(() => tooltip.remove(), 300);
    };
}
window.showFeatureExplanation = showFeatureExplanation;

/* =============================================
   TUBES INTERACTIVE BACKGROUND
   ============================================= */

async function initTubes() {
    console.log('Initializing Tubes Animation...');
    
    // We recreate the canvas each time to ensure the WebGL context and animation loop are fresh
    const container = document.getElementById('canvasContainer');
    if (!container) return;

    // Clear existing
    container.innerHTML = '<canvas id="bgCanvas"></canvas>';
    const canvas = document.getElementById('bgCanvas');

    try {
        const module = await import('https://cdn.jsdelivr.net/npm/threejs-components@0.0.19/build/cursors/tubes1.min.js');
        const TubesCursor = module.default;

        tubesApp = TubesCursor(canvas, {
            tubes: {
                colors: currentTubeColors,
                lights: {
                    intensity: 200,
                    colors: ["#83f36e", "#fe8a2e", "#ff008a", "#60aed5"]
                }
            }
        });
        console.log('Tubes Animation Active');
    } catch (error) {
        console.error("Failed to load TubesCursor:", error);
    }
}

function randomizeColors() {
    if (!tubesApp) return;
    
    const randHex = () => "#" + Math.floor(Math.random() * 16777215).toString(16).padStart(6, '0');
    currentTubeColors = [randHex(), randHex(), randHex()];
    const lightColors = [randHex(), randHex(), randHex(), randHex()];
    
    tubesApp.tubes.setColors(currentTubeColors);
    tubesApp.tubes.setLightsColors(lightColors);
    
    updateThemeFromColors(currentTubeColors[0], currentTubeColors[1]);
}
window.randomizeColors = randomizeColors;

/* =============================================
   VIEW TRANSITIONS
   ============================================= */
function enterDashboard() {
    const landing = document.getElementById('landingView');
    const dashboard = document.getElementById('dashboardView');
    
    if (landing) {
        landing.classList.remove('active');
        landing.classList.add('hidden');
    }
    if (dashboard) {
        dashboard.classList.remove('hidden');
        dashboard.classList.add('active');
    }
    
    updateThemeFromColors(currentTubeColors[0], currentTubeColors[1]);
    loadLogs();
}
window.enterDashboard = enterDashboard;

function goHome() {
    console.log('Returning to Landing Page...');
    const landing = document.getElementById('landingView');
    const dashboard = document.getElementById('dashboardView');
    
    if (dashboard) {
        dashboard.classList.remove('active');
        dashboard.classList.add('hidden');
    }
    if (landing) {
        landing.classList.remove('hidden');
        landing.classList.add('active');
        
        // Force a fresh re-init of the animation
        tubesApp = null; 
        setTimeout(() => {
            initTubes();
        }, 100);
    }
}
window.goHome = goHome;

/* =============================================
   PANEL NAVIGATION
   ============================================= */
const PANEL_META = {
    overview:   '◦ LLAMA — <span>Intelligence Overview</span>',
    howitworks: '◦ LLAMA — <span>How It Works</span>',
    url:        '◦ MODULE 01 — <span>URL Phishing Detection</span>',
    email:      '◦ MODULE 02 — <span>Email Spoofing Analysis</span>',
    sms:        '◦ MODULE 03 — <span>SMS Smishing Detection</span>',
    history:    '◦ SYSTEM — <span>Threat Interception Logs</span>'
};

function switchPanel(id) {
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    const navEl = document.getElementById('nav-' + id);
    if (navEl) navEl.classList.add('active');

    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    const pEl = document.getElementById('panel-' + id);
    if (pEl) pEl.classList.add('active');

    const topLabel = document.getElementById('topbarLabel');
    if (topLabel) topLabel.innerHTML = PANEL_META[id] || '';

    if (id === 'history') loadLogs();
}
window.switchPanel = switchPanel;

/* =============================================
   API & SCAN LOGIC
   ============================================= */
const API = 'http://127.0.0.1:5000/api';

function runScan(type) {
    const input    = document.getElementById(type + 'Input');
    const btn      = document.getElementById(type + 'Btn');
    const anim     = document.getElementById(type + 'Anim');
    const card     = document.getElementById(type + 'ResultCard');
    const infoCard = document.getElementById(type + 'InfoCard');

    if (!input) return;
    const target = input.value.trim();
    if (!target) {
        alert(type === 'url' ? 'Please enter a URL' : 'Please enter some text');
        return;
    }

    if (infoCard) infoCard.style.display = 'none';
    if (btn) btn.disabled = true;
    if (input) input.disabled = true;
    if (anim) anim.classList.add('active');
    if (card) {
        card.style.display = 'none';
        card.classList.remove('show', 'phishing');
    }

    fetch(`${API}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, type: type })
    })
    .then(async r => {
        const data = await r.json();
        if (!r.ok) {
            throw new Error(data.error || 'System Error');
        }
        return data;
    })
    .then(data => {
        if (anim) anim.classList.remove('active');
        if (btn) btn.disabled = false;
        if (input) input.disabled = false;
        
        const bad = data.analysis_result !== 'Clean' && !data.analysis_result.includes('Legitimate');
        if (bad && card) card.classList.add('phishing');

        const vIcon = document.getElementById(type + 'VIcon');
        const vName = document.getElementById(type + 'VName');
        const vConf = document.getElementById(type + 'ConfNum');
        
        if (vIcon) vIcon.innerHTML = bad ? '⚠️' : '✅';
        if (vName) vName.textContent = data.analysis_result;
        if (vConf) vConf.textContent = data.confidence + '%';

        // Set Metadata
        const risk = document.getElementById(type + 'Risk');
        const time = document.getElementById(type + 'Time');
        const acc  = document.getElementById(type + 'Acc');
        if (risk) {
            risk.textContent = data.risk_level || (bad ? 'High' : 'Low');
            risk.style.color = bad ? '#ff4d4d' : '#00e676';
        }
        if (time) time.textContent = data.processing_time || '0ms';
        if (acc)  acc.textContent  = (data.model_accuracy || 95.0) + '%';

        // Set Reasoning Text
        const vReason = document.getElementById(type + 'ReasonText');
        if (vReason) vReason.textContent = data.reason || 'No additional details available.';

        if (data.features) {
            const body = document.getElementById(type + 'FeatBody');
            if (body) {
                body.innerHTML = '<tr><th>Feature</th><th>Value</th><th>Risk</th></tr>';
                data.features.forEach(f => {
                    const isHigh = String(f.value) === '1' || String(f.value) === 'Yes' || (typeof f.value === 'number' && f.value > 0);
                    const r = isHigh ? 'HIGH' : 'LOW';
                    
                    const row = document.createElement('tr');
                    row.innerHTML = `
                        <td>
                            ${f.feature}
                            <button class="eye-btn" onclick="showFeatureExplanation('${f.feature}', event)" title="What is this?">👁</button>
                        </td>
                        <td>${f.value}</td>
                        <td><span class="rb ${r}">${r}</span></td>
                    `;
                    body.appendChild(row);
                });
            }
        }

        if (card) {
            card.style.display = 'block';
            setTimeout(() => card.classList.add('show'), 10);
        }
    })
    .catch(err => {
        if (anim) anim.classList.remove('active');
        if (btn) btn.disabled = false;
        if (input) input.disabled = false;
        alert(err.message);
    });
}
window.runScan = runScan;

function resetScan(type) {
    const input = document.getElementById(type + 'Input');
    const card  = document.getElementById(type + 'ResultCard');
    const info  = document.getElementById(type + 'InfoCard');
    if (input) input.value = '';
    if (card) { card.style.display = 'none'; card.classList.remove('show'); }
    if (info) info.style.display = 'block';
}
window.resetScan = resetScan;

function loadLogs() {
    fetch(`${API}/logs?limit=25`)
    .then(r => r.json())
    .then(data => {
        const tbody = document.getElementById('logBody');
        if (!tbody) return;
        tbody.innerHTML = '';
        data.forEach(log => {
            const bad = log.analysis_result !== 'Clean';
            tbody.innerHTML += `
                <tr>
                    <td>${log.timestamp}</td>
                    <td>${log.target_vector}</td>
                    <td><span class="${bad ? 't' : 's'}">${log.analysis_result}</span></td>
                    <td>${log.confidence}%</td>
                    <td>${log.action_taken}</td>
                </tr>
            `;
        });
    });
}

function toggleTheme() {
    document.body.classList.toggle('dark-theme');
    const icon = document.getElementById('themeIcon');
    if (icon) icon.textContent = document.body.classList.contains('dark-theme') ? '☀️' : '🌙';
}
window.toggleTheme = toggleTheme;

document.addEventListener('DOMContentLoaded', () => {
    initTubes();

    // ENTER KEY LISTENERS
    ['url', 'email', 'sms'].forEach(type => {
        const input = document.getElementById(type + 'Input');
        if (input) {
            input.addEventListener('keyup', (e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                    runScan(type);
                }
            });
        }
    });

    // Close tooltips on outside click
    document.addEventListener('click', () => {
        document.querySelectorAll('.feature-tooltip').forEach(el => {
            el.classList.remove('active');
            setTimeout(() => el.remove(), 300);
        });
    });
});
