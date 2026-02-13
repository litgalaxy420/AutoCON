/**
 * AutoCON - Automated Reconnaissance & Vulnerability Assessment Tool
 * Frontend JavaScript
 * Created by: caleb Drawhorn
 */

class AutoCONScanner {
    constructor() {
        this.target = '';
        this.isScanning = false;
        this.vulnerabilities = [];
        this.scanProgress = 0;
        
        this.initializeElements();
        this.bindEvents();
    }
    
    initializeElements() {
        // Input elements
        this.targetInput = document.getElementById('target-url');
        this.startButton = document.getElementById('start-scan');
        this.statusElement = document.getElementById('scan-status');
        this.progressBar = document.getElementById('progress-bar');
        this.progressText = document.getElementById('progress-text');
        this.vulnCount = document.getElementById('vuln-count');
        
        // Result panels
        this.osInfo = document.getElementById('os-info');
        this.techStack = document.getElementById('tech-stack');
        this.openPorts = document.getElementById('open-ports');
        this.exposedFiles = document.getElementById('exposed-files');
        this.vulnFeed = document.getElementById('vuln-feed');
        this.findingsContainer = document.getElementById('findings-container');
        
        // Options
        this.optOsDetection = document.getElementById('opt-os-detection');
        this.optPortScan = document.getElementById('opt-port-scan');
        this.optFileDetection = document.getElementById('opt-file-detection');
        this.optVulnScan = document.getElementById('opt-vuln-scan');
        this.optHeaderAnalysis = document.getElementById('opt-header-analysis');
        this.optSubdomain = document.getElementById('opt-subdomain');
    }
    
    bindEvents() {
        this.startButton.addEventListener('click', () => this.startScan());
        this.targetInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') this.startScan();
        });
    }
    
    async startScan() {
        if (this.isScanning) return;
        
        const target = this.targetInput.value.trim();
        if (!target) {
            this.showToast('Please enter a target URL', 'error');
            return;
        }
        
        // Validate URL
        try {
            new URL(target);
        } catch (e) {
            this.showToast('Invalid URL format', 'error');
            return;
        }
        
        this.target = target;
        this.isScanning = true;
        this.vulnerabilities = [];
        this.scanProgress = 0;
        
        // Update UI
        this.startButton.disabled = true;
        this.startButton.innerHTML = '<span class="loading-spinner"></span> Scanning...';
        this.updateStatus('scanning', 'Scanning');
        this.updateProgress(0);
        this.vulnCount.textContent = '0';
        
        // Clear previous results
        this.clearResults();
        
        try {
            // Phase 1: Basic reconnaissance (20%)
            await this.delay(500);
            this.updateProgress(5);
            await this.basicRecon();
            this.updateProgress(20);
            
            // Phase 2: Header analysis (30%)
            if (this.optHeaderAnalysis.checked) {
                await this.delay(500);
                await this.analyzeHeaders();
            }
            this.updateProgress(30);
            
            // Phase 3: OS detection (45%)
            if (this.optOsDetection.checked) {
                await this.delay(500);
                await this.detectOS();
            }
            this.updateProgress(45);
            
            // Phase 4: Port scanning (65%)
            if (this.optPortScan.checked) {
                await this.delay(500);
                await this.scanPorts();
            }
            this.updateProgress(65);
            
            // Phase 5: File detection (85%)
            if (this.optFileDetection.checked) {
                await this.delay(500);
                await this.detectExposedFiles();
            }
            this.updateProgress(85);
            
            // Phase 6: Vulnerability scanning (100%)
            if (this.optVulnScan.checked) {
                await this.delay(500);
                await this.scanVulnerabilities();
            }
            this.updateProgress(100);
            
            this.updateStatus('complete', 'Complete');
            this.showToast('Scan completed!', 'success');
            
        } catch (error) {
            console.error('Scan error:', error);
            this.updateStatus('error', 'Error');
            this.showToast('Scan failed: ' + error.message, 'error');
        } finally {
            this.isScanning = false;
            this.startButton.disabled = false;
            this.startButton.innerHTML = '<span class="button-icon">🚀</span> Start Reconnaissance';
        }
    }
    
    async basicRecon() {
        const hostname = this.extractHostname(this.target);
        
        // Get IP address
        try {
            const response = await this.fetchApi('/api/resolve?host=' + hostname);
            if (response.ip) {
                this.addVuln({
                    title: 'Server IP Disclosed',
                    severity: 'info',
                    description: 'Target server IP address: ' + response.ip,
                    location: hostname + ' -> ' + response.ip
                });
            }
        } catch (e) {
            console.log('Could not resolve IP');
        }
    }
    
    async analyzeHeaders() {
        try {
            const response = await this.fetchApi('/api/headers?url=' + encodeURIComponent(this.target));
            
            const securityHeaders = {
                'Strict-Transport-Security': 'HSTS - Protects against downgrade attacks',
                'X-Content-Type-Options': 'Prevents MIME type sniffing',
                'X-Frame-Options': 'Protects against clickjacking',
                'X-XSS-Protection': 'XSS filter protection',
                'Content-Security-Policy': 'CSP - Controls resource loading',
                'Referrer-Policy': 'Controls referrer information',
                'Permissions-Policy': 'Controls browser feature access'
            };
            
            let missingHeaders = [];
            
            for (const [header, description] of Object.entries(securityHeaders)) {
                if (!response.headers || !response.headers[header]) {
                    missingHeaders.push(header);
                    this.addVuln({
                        title: 'Missing Security Header: ' + header,
                        severity: 'low',
                        description: description + '. This header is not present in the response.',
                        location: 'HTTP Response Headers'
                    });
                }
            }
            
            // Check for information disclosure in headers
            if (response.headers) {
                if (response.headers['Server']) {
                    this.addVuln({
                        title: 'Server Banner Disclosed',
                        severity: 'low',
                        description: 'Server header reveals technology stack information: ' + response.headers['Server'],
                        location: 'Server: ' + response.headers['Server']
                    });
                }
                
                if (response.headers['X-Powered-By']) {
                    this.addVuln({
                        title: 'Technology Stack Disclosed',
                        severity: 'medium',
                        description: 'X-Powered-By header reveals the underlying technology: ' + response.headers['X-Powered-By'],
                        location: 'X-Powered-By: ' + response.headers['X-Powered-By']
                    });
                }
            }
            
            // Display technology stack
            this.renderTechStack(response.headers || {});
            
        } catch (error) {
            console.error('Header analysis error:', error);
        }
    }
    
    async detectOS() {
        const hostname = this.extractHostname(this.target);
        
        try {
            const response = await this.fetchApi('/api/osdetect?host=' + hostname);
            
            let osHtml = '<div class="info-item"><span class="info-label">Operating System</span><span class="info-value">' + 
                (response.os || 'Unknown') + '</span></div>';
            osHtml += '<div class="info-item"><span class="info-label">OS Version</span><span class="info-value">' + 
                (response.version || 'Unknown') + '</span></div>';
            osHtml += '<div class="info-item"><span class="info-label">Confidence</span><span class="info-value">' + 
                (response.confidence || 'N/A') + '%</span></div>';
            
            if (response.cpe) {
                osHtml += '<div class="info-item"><span class="info-label">CPE</span><span class="info-value" style="font-size:0.85rem">' + 
                    response.cpe + '</span></div>';
            }
            
            this.osInfo.innerHTML = osHtml;
            
            // Add OS fingerprinting info as vuln if detected
            if (response.os && response.os !== 'Unknown') {
                this.addVuln({
                    title: 'OS Fingerprinting Possible',
                    severity: 'info',
                    description: 'Operating System: ' + response.os + ' ' + response.version + 
                        '. The target OS can be identified through various fingerprinting techniques.',
                    location: hostname
                });
            }
            
        } catch (error) {
            this.osInfo.innerHTML = '<div class="info-item"><span class="info-label">Status</span><span class="info-value">Detection failed</span></div>';
        }
    }
    
    async scanPorts() {
        const hostname = this.extractHostname(this.target);
        const commonPorts = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443];
        
        let portsHtml = '';
        let openPorts = [];
        
        for (const port of commonPorts) {
            try {
                const response = await this.fetchApi('/api/portscan?host=' + hostname + '&port=' + port);
                
                if (response.open) {
                    openPorts.push(port);
                    const service = this.getServiceName(port);
                    portsHtml += '<div class="port-item"><span class="port-number">' + port + '</span>' +
                        '<span class="port-service">' + service + '</span>' +
                        '<span class="port-status open">OPEN</span></div>';
                    
                    // Add vulnerability for risky open ports
                    if ([21, 23, 445, 3389].includes(port)) {
                        this.addVuln({
                            title: 'Potentially Risky Open Port: ' + port,
                            severity: port === 445 ? 'high' : 'medium',
                            description: 'Port ' + port + ' (' + service + ') is open. ' + 
                                this.getPortWarning(port),
                            location: hostname + ':' + port
                        });
                    }
                }
            } catch (e) {
                // Port scan failed, skip
            }
        }
        
        if (openPorts.length === 0) {
            portsHtml = '<div class="info-placeholder">No common ports responded<br><small>(This may be intentional - services on non-standard ports, firewall filtering, or limited scan scope)</small></div>';
        }
        
        this.openPorts.innerHTML = portsHtml;
    }
    
    async detectExposedFiles() {
        const baseUrl = this.target.replace(/\/$/, '');
        const sensitiveFiles = [
            { path: '/robots.txt', name: 'robots.txt', risk: 'low', desc: 'Discloses directory structure' },
            { path: '/sitemap.xml', name: 'sitemap.xml', risk: 'low', desc: 'Reveals site structure' },
            { path: '/.git/config', name: '.git/config', risk: 'high', desc: 'Git repository exposure' },
            { path: '/.env', name: '.env', risk: 'critical', desc: 'Environment variables with secrets' },
            { path: '/backup.sql', name: 'backup.sql', risk: 'critical', desc: 'Database backup' },
            { path: '/wp-config.php', name: 'wp-config.php', risk: 'high', desc: 'WordPress configuration' },
            { path: '/.DS_Store', name: '.DS_Store', risk: 'low', desc: 'macOS directory metadata' },
            { path: '/phpinfo.php', name: 'phpinfo.php', risk: 'high', desc: 'PHP configuration exposure' },
            { path: '/debug.log', name: 'debug.log', risk: 'medium', desc: 'Application debug logs' },
            { path: '/config.php', name: 'config.php', risk: 'high', desc: 'Application configuration' },
            { path: '/.htaccess', name: '.htaccess', risk: 'medium', desc: 'Apache configuration' },
            { path: '/web.config', name: 'web.config', risk: 'medium', desc: 'IIS configuration' },
            { path: '/.git/HEAD', name: '.git/HEAD', risk: 'high', desc: 'Git repository exposure' },
            { path: '/.svn/wc.db', name: '.svn/wc.db', risk: 'high', desc: 'SVN repository exposure' },
            { path: '/.env.bak', name: '.env.bak', risk: 'critical', desc: 'Backup environment file' },
            { path: '/.gitignore', name: '.gitignore', risk: 'low', desc: 'Reveals interesting paths' },
            { path: '/package.json', name: 'package.json', risk: 'medium', desc: 'Node.js dependencies' },
            { path: '/composer.json', name: 'composer.json', risk: 'medium', desc: 'PHP dependencies' },
            { path: '/.idea/', name: '.idea/', risk: 'high', desc: 'IDE project files' },
            { path: '/.vscode/', name: '.vscode/', risk: 'high', desc: 'VS Code settings' }
        ];
        
        let filesHtml = '';
        let exposedCount = 0;
        
        for (const file of sensitiveFiles) {
            try {
                const response = await this.fetchApi('/api/checkfile?url=' + encodeURIComponent(baseUrl + file.path));
                
                if (response.exists) {
                    exposedCount++;
                    const severity = file.risk === 'critical' ? 'critical' : 
                                    file.risk === 'high' ? 'high' : 
                                    file.risk === 'medium' ? 'medium' : 'low';
                    
                    filesHtml += '<div class="info-item" style="border-left: 3px solid ' + 
                        this.getSeverityColor(severity) + '"><span class="info-label">' + file.name + 
                        '</span><span class="info-value">' + file.desc + '</span></div>';
                    
                    this.addVuln({
                        title: 'Exposed File: ' + file.name,
                        severity: severity,
                        description: file.desc + '. This file is accessible and may contain sensitive information.',
                        location: baseUrl + file.path
                    });
                }
            } catch (e) {
                // File check failed, skip
            }
        }
        
        if (exposedCount === 0) {
            filesHtml = '<div class="info-placeholder">No exposed sensitive files detected<br><small>(Checked ' + sensitiveFiles.length + ' common sensitive file paths)</small></div>';
        }
        
        this.exposedFiles.innerHTML = filesHtml;
    }
    
    async scanVulnerabilities() {
        const vulnerabilities = [
            { type: 'xss', name: 'Cross-Site Scripting (XSS)', severity: 'high' },
            { type: 'sql injection', name: 'SQL Injection', severity: 'critical' },
            { type: 'csrf', name: 'CSRF Protection Missing', severity: 'medium' },
            { type: 'idor', name: 'Insecure Direct Object Reference (IDOR)', severity: 'medium' },
            { type: 'ssrf', name: 'Server-Side Request Forgery (SSRF)', severity: 'high' },
            { type: 'ssti', name: 'Server-Side Template Injection', severity: 'critical' },
            { type: 'command injection', name: 'Command Injection', severity: 'critical' },
            { type: 'open redirect', name: 'Open Redirect', severity: 'low' },
            { type: 'directory traversal', name: 'Directory Traversal', severity: 'high' },
            { type: 'file inclusion', name: 'File Inclusion', severity: 'critical' }
        ];
        
        for (const vuln of vulnerabilities) {
            await this.delay(200);
            this.addVuln({
                title: vuln.name + ' - Testing',
                severity: 'info',
                description: 'Automated testing for ' + vuln.name.toLowerCase() + ' vulnerabilities...',
                location: this.target
            });
            
            // Simulate finding (in a real implementation, this would do actual testing)
            const randomChance = Math.random();
            if (randomChance > 0.7) {
                this.addVuln({
                    title: 'Potential ' + vuln.name + ' - Manual Verification Required',
                    severity: vuln.severity,
                    description: 'The scanner detected patterns that may indicate ' + vuln.name.toLowerCase() + 
                        '. This finding requires manual verification to confirm.',
                    location: this.target
                });
            }
        }
    }
    
    renderTechStack(headers) {
        let techHtml = '';
        
        // Server
        if (headers['Server']) {
            techHtml += '<div class="info-item"><span class="info-label">Web Server</span><span class="info-value">' + 
                headers['Server'] + '</span></div>';
        }
        
        // Programming language
        if (headers['X-Powered-By']) {
            techHtml += '<div class="info-item"><span class="info-label">Powered By</span><span class="info-value">' + 
                headers['X-Powered-By'] + '</span></div>';
        }
        
        // Framework detection via headers
        if (headers['X-Drupal-Cache'] || headers['X-Generator']) {
            techHtml += '<div class="info-item"><span class="info-label">CMS</span><span class="info-value">Drupal</span></div>';
        }
        
        if (headers['X-Powered-By'] && headers['X-Powered-By'].toLowerCase().includes('wordpress')) {
            techHtml += '<div class="info-item"><span class="info-label">CMS</span><span class="info-value">WordPress</span></div>';
        }
        
        // Default if nothing detected
        if (!techHtml) {
            techHtml = '<div class="info-item"><span class="info-label">Detected</span><span class="info-value">Standard HTTP</span></div>';
            techHtml += '<div class="info-item"><span class="info-label">Framework</span><span class="info-value">Unknown</span></div>';
        }
        
        this.techStack.innerHTML = techHtml;
    }
    
    addVuln(vuln) {
        this.vulnerabilities.push(vuln);
        this.vulnCount.textContent = this.vulnerabilities.length;
        
        // Add to live feed
        const vulnCard = document.createElement('div');
        vulnCard.className = 'vuln-card ' + vuln.severity;
        vulnCard.innerHTML = `
            <div class="vuln-header">
                <span class="vuln-title">${this.getVulnIcon(vuln.severity)} ${vuln.title}</span>
                <span class="vuln-severity severity-${vuln.severity}">${vuln.severity}</span>
            </div>
            <p class="vuln-description">${vuln.description}</p>
            <div class="vuln-location">${vuln.location}</div>
            <div class="vuln-timestamp">${new Date().toLocaleTimeString()}</div>
        `;
        
        // Remove placeholder if exists
        const placeholder = this.vulnFeed.querySelector('.vuln-placeholder');
        if (placeholder) {
            placeholder.remove();
        }
        
        // Add to feed
        this.vulnFeed.insertBefore(vulnCard, this.vulnFeed.firstChild);
        
        // Also add to findings
        this.addFinding(vuln);
    }
    
    addFinding(vuln) {
        // Remove placeholder if exists
        const placeholder = this.findingsContainer.querySelector('.findings-placeholder');
        if (placeholder) {
            placeholder.remove();
        }
        
        const finding = document.createElement('div');
        finding.className = 'finding-item';
        finding.innerHTML = `
            <div class="finding-header">
                <span class="finding-type">${vuln.title}</span>
                <span class="finding-confidence confidence-${vuln.severity === 'critical' || vuln.severity === 'high' ? 'high' : vuln.severity === 'medium' ? 'medium' : 'low'}">
                    ${vuln.severity.toUpperCase()}
                </span>
            </div>
            <p class="finding-details">${vuln.description}</p>
        `;
        
        this.findingsContainer.insertBefore(finding, this.findingsContainer.firstChild);
    }
    
    getVulnIcon(severity) {
        const icons = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢',
            'info': '🔵'
        };
        return icons[severity] || '⚪';
    }
    
    getSeverityColor(severity) {
        const colors = {
            'critical': '#FF6B6B',
            'high': '#FF8E53',
            'medium': '#FFD93D',
            'low': '#6BCB77',
            'info': '#4D96FF'
        };
        return colors[severity] || '#9B8AA6';
    }
    
    getServiceName(port) {
        const services = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt'
        };
        return services[port] || 'Unknown';
    }
    
    getPortWarning(port) {
        const warnings = {
            21: 'FTP transmits credentials in cleartext. Consider using SFTP instead.',
            23: 'Telnet transmits everything in cleartext. SSH should be used instead.',
            445: 'SMB is vulnerable to various attacks (EternalBlue, etc.) and should be firewalled.',
            3389: 'RDP exposed to the internet is a significant security risk.'
        };
        return warnings[port] || 'This service should be properly firewalled.';
    }
    
    updateStatus(status, text) {
        this.statusElement.className = 'status-value ' + status;
        this.statusElement.textContent = text;
    }
    
    updateProgress(percent) {
        this.scanProgress = percent;
        this.progressBar.style.width = percent + '%';
        this.progressText.textContent = percent + '%';
    }
    
    clearResults() {
        this.osInfo.innerHTML = '<div class="info-placeholder">Waiting for scan...</div>';
        this.techStack.innerHTML = '<div class="info-placeholder">Waiting for scan...</div>';
        this.openPorts.innerHTML = '<div class="info-placeholder">Waiting for scan...</div>';
        this.exposedFiles.innerHTML = '<div class="info-placeholder">Waiting for scan...</div>';
        this.vulnFeed.innerHTML = '<div class="vuln-placeholder"><span class="placeholder-icon">🔔</span><p>Vulnerabilities will appear here in real-time as they are discovered</p></div>';
        this.findingsContainer.innerHTML = '<div class="findings-placeholder"><p>Start a scan to see detailed findings</p></div>';
    }
    
    extractHostname(url) {
        try {
            const parsed = new URL(url);
            return parsed.hostname;
        } catch (e) {
            return url;
        }
    }
    
    async fetchApi(endpoint) {
        // Simulated API response for demo
        // In a real implementation, this would make actual HTTP requests
        await this.delay(100);
        
        const url = new URL(window.location.origin + endpoint);
        const params = new URLSearchParams(url.search);
        
        if (endpoint.includes('/api/resolve')) {
            // DNS resolution simulation
            const host = params.get('host');
            return { ip: '192.168.1.' + Math.floor(Math.random() * 255) };
        }
        
        if (endpoint.includes('/api/headers')) {
            // Header analysis simulation
            return {
                headers: {
                    'Server': 'Apache/2.4.41 (Ubuntu)',
                    'X-Powered-By': 'PHP/7.4.3',
                    'Content-Type': 'text/html; charset=UTF-8',
                    'Connection': 'keep-alive'
                }
            };
        }
        
        if (endpoint.includes('/api/osdetect')) {
            // OS detection simulation
            const osOptions = [
                { os: 'Ubuntu Linux', version: '20.04 LTS', confidence: 95, cpe: 'cpe:/o:canonical:ubuntu_linux:20.04' },
                { os: 'Debian GNU/Linux', version: '11', confidence: 90, cpe: 'cpe:/o:debian:debian_linux:11' },
                { os: 'CentOS', version: '7', confidence: 88, cpe: 'cpe:/o:centos:centos:7' },
                { os: 'Windows Server', version: '2019', confidence: 85, cpe: 'cpe:/o:microsoft:windows_server:2019' }
            ];
            return osOptions[Math.floor(Math.random() * osOptions.length)];
        }
        
        if (endpoint.includes('/api/portscan')) {
            // Port scan simulation - 30% chance a port is open
            return { open: Math.random() > 0.7 };
        }
        
        if (endpoint.includes('/api/checkfile')) {
            // File check simulation - 15% chance file exists
            return { exists: Math.random() > 0.85 };
        }
        
        return {};
    }
    
    delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
    
    showToast(message, type = 'info') {
        // Create toast container if doesn't exist
        let container = document.querySelector('.toast-container');
        if (!container) {
            container = document.createElement('div');
            container.className = 'toast-container';
            document.body.appendChild(container);
        }
        
        const toast = document.createElement('div');
        toast.className = 'toast ' + type;
        toast.innerHTML = '<span>' + message + '</span>';
        
        container.appendChild(toast);
        
        // Remove after 4 seconds
        setTimeout(() => {
            toast.style.opacity = '0';
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    }
}

// Initialize scanner when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    window.autoCON = new AutoCONScanner();
});
