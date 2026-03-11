// Загрузка вопросов при открытии страницы
document.addEventListener('DOMContentLoaded', function() {
    loadQuestions();
});

// Загрузка всех вопросов
function loadQuestions() {
    // В реальном приложении здесь был бы fetch запрос к API
    const questions = JSON.parse(localStorage.getItem('studentQuestions')) || [];

    displayQuestions(questions);
}

// Отображение вопросов
function displayQuestions(questions) {
    const questionsList = document.getElementById('questionsList');

    if (questions.length === 0) {
        questionsList.innerHTML = `
            <div class="no-messages" style="text-align: center; padding: 40px; color: #999;">
                На данный момент вопросов от учеников нет.
            </div>
        `;
        return;
    }

    // Сортируем вопросы: сначала ожидающие ответа, затем по дате (новые сверху)
    questions.sort((a, b) => {
        if (a.status === 'pending' && b.status !== 'pending') return -1;
        if (a.status !== 'pending' && b.status === 'pending') return 1;
        return new Date(b.date) - new Date(a.date);
    });

    questionsList.innerHTML = '';

    questions.forEach(question => {
        const questionCard = document.createElement('div');
        questionCard.className = 'question-card';

        let statusBadge = '';
        if (question.status === 'pending') {
            statusBadge = '<span class="status-badge status-pending">Ожидает ответа</span>';
        } else if (question.status === 'answered') {
            statusBadge = '<span class="status-badge status-answered">Отвечено</span>';
        }

        questionCard.innerHTML = `
            <div class="question-header">
                <div class="student-info">
                    <div style="font-size: 18px; font-weight: bold; margin-bottom: 5px;">
                        ${question.studentName}
                    </div>
                    <div style="display: flex; gap: 15px; font-size: 14px; color: #555;">
                        <span><strong>Класс:</strong> ${question.studentClass}</span>
                        <span><strong>ID:</strong> ${question.studentId}</span>
                        <span><strong>Логин:</strong> ${question.studentLogin || 'ivanov_i'}</span>
                    </div>
                    ${statusBadge}
                </div>
                <div class="question-date">${formatDate(question.date)}</div>
            </div>
            <div class="question-text">
                <strong>Вопрос:</strong><br>
                ${question.text}
            </div>
            ${question.reply ? `
                <div class="reply-display">
                    <strong>Ваш ответ:</strong><br>
                    ${question.reply}
                    <div style="font-size: 12px; color: #666; margin-top: 5px;">
                        Ответ отправлен: ${question.replyDate ? formatDate(question.replyDate) : formatDate(question.date)}
                    </div>
                </div>
            ` : ''}
            ${question.status === 'pending' ? `
                <div class="reply-section" id="replySection-${question.id}">
                    <textarea class="reply-textarea" id="replyText-${question.id}" placeholder="Введите ваш ответ ученику..."></textarea>
                    <div style="display: flex; gap: 10px;">
                        <button class="btn btn-success" onclick="sendReply(${question.id})">Отправить ответ</button>
                        <button class="btn btn-danger" onclick="cancelReply(${question.id})">Отмена</button>
                    </div>
                </div>
                <button class="btn btn-primary" onclick="showReplySection(${question.id})">Ответить</button>
            ` : ''}
        `;

        questionsList.appendChild(questionCard);
    });
}

// Показать поле для ответа
function showReplySection(questionId) {
    document.getElementById(`replySection-${questionId}`).style.display = 'block';
    event.target.style.display = 'none';
}

// Скрыть поле для ответа
function cancelReply(questionId) {
    document.getElementById(`replySection-${questionId}`).style.display = 'none';
    event.target.parentElement.parentElement.previousElementSibling.style.display = 'block';
    document.getElementById(`replyText-${questionId}`).value = '';
}

// Отправка ответа
function sendReply(questionId) {
    const replyText = document.getElementById(`replyText-${questionId}`).value.trim();

    if (!replyText) {
        alert('Пожалуйста, введите текст ответа');
        return;
    }

    // В реальном приложении здесь был бы fetch запрос к API
    const questions = JSON.parse(localStorage.getItem('studentQuestions')) || [];
    const questionIndex = questions.findIndex(q => q.id === questionId);

    if (questionIndex !== -1) {
        questions[questionIndex].reply = replyText;
        questions[questionIndex].status = 'answered';
        questions[questionIndex].replyDate = new Date().toISOString();

        localStorage.setItem('studentQuestions', JSON.stringify(questions));
        loadQuestions();

        alert('Ответ отправлен ученику!');
    }
}

// Форматирование даты
function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleString('ru-RU', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}