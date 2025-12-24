// State
let isRunning = false;
let chartInstance = null;

// Init
document.addEventListener('DOMContentLoaded', () => {
    initChart();
    pollData();
    pollStatus();
    setInterval(pollData, 1000); // 1s refresh
    setInterval(pollStatus, 3000); // 3s status check
});

// Chart.js Setup
function initChart() {
    const ctx = document.getElementById('protocolChart').getContext('2d');
    chartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['TCP', 'UDP', 'ICMP', 'Other'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#3b82f6', '#f59e0b', '#ef4444', '#64748b'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { color: '#94a3b8' } }
            }
        }
    });
}

// API Interactions
async function toggleSniffer() {
    const action = isRunning ? 'stop' : 'start';
    const btn = document.getElementById('toggle-btn');

    // Optimistic UI update
    btn.innerText = 'PROCESSING...';

    try {
        const res = await fetch(`/api/control?action=${action}`, { method: 'POST' });
        const data = await res.json();
        pollStatus(); // sync truth
    } catch (e) {
        console.error(e);
        alert("API Error");
    }
}

async function addThreat() {
    const ipInput = document.getElementById('threat-ip');
    const ip = ipInput.value;
    if (!ip) return;

    try {
        await fetch(`/api/threats?ip=${ip}`, { method: 'POST' });
        ipInput.value = '';
        alert(`Blocked IP: ${ip}`);
    } catch (e) {
        console.error(e);
    }
}

async function pollStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        isRunning = data.running;

        const badge = document.getElementById('status-indicator');
        const btn = document.getElementById('toggle-btn');

        if (isRunning) {
            badge.innerText = "RUNNING";
            badge.className = "px-4 py-2 rounded font-bold text-white bg-green-600 animate-pulse";
            btn.innerText = "STOP ENGINE";
        } else {
            badge.innerText = "STOPPED";
            badge.className = "px-4 py-2 rounded font-bold text-white bg-red-600";
            btn.innerText = "START ENGINE";
        }
    } catch (e) { console.error(e); }
}

async function pollData() {
    // 1. Fetch Stats
    try {
        const statsRes = await fetch('/api/stats');
        const stats = await statsRes.json();

        document.getElementById('metric-total').innerText = stats.total_packets;
        document.getElementById('metric-blocked').innerText = stats.blocked_packets;
        document.getElementById('metric-allowed').innerText = stats.allowed_packets;

        // Update Chart
        const map = { 'TCP': 0, 'UDP': 1, 'ICMP': 2, 'OTHER': 3 };
        const chartData = [0, 0, 0, 0];

        stats.protocols.forEach(p => {
            const idx = map[p.protocol] !== undefined ? map[p.protocol] : 3;
            chartData[idx] = p.count;
        });

        chartInstance.data.datasets[0].data = chartData;
        chartInstance.update();

    } catch (e) { console.error(e); }

    // 2. Fetch Logs
    try {
        const logRes = await fetch('/api/logs');
        const logs = await logRes.json();
        const tbody = document.getElementById('log-table-body');
        tbody.innerHTML = '';

        logs.forEach(log => {
            const row = document.createElement('tr');
            row.className = 'log-row border-b border-gray-800 text-sm hover:bg-gray-800 transition';

            const actionClass = log.action.includes('BLOCK') ? 'action-block' : 'action-allow';

            row.innerHTML = `
                <td class="p-3 text-gray-400 font-mono">${log.timestamp}</td>
                <td class="p-3 text-white font-mono">${log.src_ip}</td>
                <td class="p-3 text-white font-mono">${log.dst_ip}</td>
                <td class="p-3">
                    <span class="bg-gray-700 text-gray-300 px-2 py-1 rounded text-xs font-bold">${log.protocol}</span>
                </td>
                <td class="p-3 text-gray-400">${log.port}</td>
                <td class="p-3">
                    <span class="status-badge ${actionClass}">${log.action}</span>
                </td>
            `;
            tbody.appendChild(row);
        });
    } catch (e) { console.error(e); }
}
