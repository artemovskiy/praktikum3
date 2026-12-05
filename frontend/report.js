(function () {
	const canvas = document.getElementById('scoreCanvas');
	const ctx = canvas.getContext('2d');

	function drawScore(score) {
		if (!ctx) return;
		const size = 120;
		canvas.width = size;
		canvas.height = size;
		const percent = Math.min(100, Math.max(0, score)) / 100;
		const angle = percent * 2 * Math.PI;
		const cx = size / 2,
			cy = size / 2,
			rad = 52;
		ctx.clearRect(0, 0, size, size);
		ctx.beginPath();
		ctx.arc(cx, cy, rad, 0, 2 * Math.PI);
		ctx.strokeStyle = '#cbd5e1';
		ctx.lineWidth = 8;
		ctx.stroke();
		ctx.beginPath();
		ctx.arc(cx, cy, rad, -Math.PI / 2, -Math.PI / 2 + angle);
		const grad = ctx.createLinearGradient(0, 0, size, size);
		grad.addColorStop(0, score >= 70 ? '#2ecc71' : score >= 40 ? '#f39c12' : '#e74c3c');
		grad.addColorStop(1, score >= 70 ? '#27ae60' : score >= 40 ? '#e67e22' : '#c0392b');
		ctx.strokeStyle = grad;
		ctx.stroke();
	}

	const field = id => document.getElementById(id);
    function formatVerdict(verdict) {
        const reasons = new Map([
            ['ddos', 'обнаружены признаки DDoS-атаки'],
            ['bruteforce', 'обнаружены признаки подбора пароля'],
            ['dns-tunnel', 'обнаружены признаки DNS-туннелирования'],
            ['sql-injection', 'обнаружены признаки SQL-инъекции']
        ]);
        return verdict.split('; ').map(entry => {
            const match = /^(.+): (\S+) \(([^()]*)\)$/u.exec(entry);
            if (!match) return entry;
            const [, target, action, reason] = match;
            const service = target.toUpperCase();
            switch (action) {
                case 'allow': return `Политика безопасности разрешает доступ к сервису ${service}.`;
                case 'deny': return `Политика безопасности запрещает доступ к сервису ${service}.`;
                case 'block': return `Заблокировать доступ к сервису ${service}: ${reasons.get(reason) ?? reason}.`;
                case 'lockout': return 'Ограничить попытки входа по SSH из-за подбора пароля.';
                case 'monitor': return reason === 'port-scan' ? 'Проверить сетевой трафик на сканирование портов.' : 'Продолжить мониторинг сети.';
                case 'escalate': return 'Передать инцидент в центр мониторинга безопасности из-за высокого риска.';
                case 'isolate': return `Изолировать критически важный узел «${target}».`;
                default: return entry;
            }
        }).join('\n');
    }
    const threatNames = new Map([
        ['high-rate', 'Высокая интенсивность трафика'],
        ['ddos-attack', 'Признаки DDoS-атаки'],
        ['brute-force-symptom', 'Много неудачных попыток входа'],
        ['brute-force-attack', 'Подбор пароля'],
        ['scan-symptom', 'Обнаружены SYN-запросы'],
        ['port-scan-attack', 'Сканирование портов'],
        ['dns-tunnel-symptom', 'Подозрительная сигнатура в DNS-трафике'],
        ['dns-tunnel-attack', 'Туннелирование через DNS'],
        ['app-attack-symptom', 'В запросе обнаружена сигнатура SQL-инъекции'],
        ['app-attack', 'SQL-инъекция']
    ]);
    const severityLabels = {high: 'Высокая', medium: 'Средняя', low: 'Низкая'};

    const severityOrder = {high: 0, medium: 1, low: 2};

    function riskEntries(report) {
        const entries = report.threats.map(threat => {
            const match = /^(\S+) \((high|medium|low)\)$/.exec(threat);
            if (!match) return {text: threat};
            return {severity: match[2], text: `${severityLabels[match[2]]} опасность. ${threatNames.get(match[1]) ?? match[1]}.`};
        });
        if (!entries.length) entries.push({text: 'По данным события признаков угроз не выявлено.'});
        return entries.sort((a, b) => (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3));
    }
    const download = field('downloadFullReportBtn');
    let current, version = 0;
    function clear(message) {
        version++;
        current = null;
        download.disabled = true;
        drawScore(0);
        field('scoreValue').textContent = '—';
        field('gradeBadge').textContent = message;
        field('riskLogContainer').replaceChildren();
    }
    async function assess() {
        clear('Идёт проверка…');
        const request = version;
        const event = {};
        for (const input of document.querySelectorAll('input[id],select[id]')) {
            event[input.id] = input.type === 'number' ? (input.value === '' ? null : Number(input.value)) : input.value;
        }
        try {
            const response = await fetch('/api/assessment', {
                method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(event)
            });
            if (!response.ok) throw Error(response.status === 400 ? 'Проверьте параметры события.' : 'Сервис оценки недоступен.');
            const report = await response.json();
            if (request !== version) return;
            current = report;
            drawScore(report.score);
            field('scoreValue').textContent = report.score ?? '—';
            field('gradeBadge').textContent = report.grade;
            for (const {text, severity} of riskEntries(report)) {
                const entry = document.createElement('div');
                entry.className = 'risk-entry';
                if (severity) entry.dataset.severity = severity;
                entry.textContent = text;
                field('riskLogContainer').append(entry);
            }
            const advice = document.createElement('section');
            advice.className = 'recommendations';
            const title = document.createElement('h3');
            title.textContent = 'Рекомендации';
            const list = document.createElement('ul');
            for (const text of formatVerdict(report.recommendation).split('\n')) {
                const item = document.createElement('li');
                item.textContent = text;
                list.append(item);
            }
            advice.append(title, list);
            field('riskLogContainer').append(advice);
            download.disabled = false;
        } catch (error) {
            if (request === version) clear('Ошибка проверки. ' + error.message);
        }
    }
    document.addEventListener('input', () => clear('Параметры изменены. Повторите проверку.'));
    field('checkNetworkBtn').addEventListener('click', assess);
    download.addEventListener('click', () => {
        if (!current) return;
        const text = ['Отчёт оценки безопасности сети', ...Object.entries(current.event).map(([k,v]) => k + ': ' + v),
            'Оценка: ' + current.score + '/100 (' + current.grade + ')', formatVerdict(current.verdict),
            ...riskEntries(current).map(entry => entry.text), '', 'Рекомендации', formatVerdict(current.recommendation)].join('\n');
        const url = URL.createObjectURL(new Blob([text], {type:'text/plain;charset=utf-8'}));
        const link = document.createElement('a');
        link.href = url;
        link.download = 'security_report.txt';
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    assess();
})();
