// Имитация данных ученика
const currentStudent = {
    id: 1,
    name: "Иван",
    surname: "Иванов",
    class: "10м",
    login: "ivanov_i"
};

// Загрузка вопросов при открытии страницы
document.addEventListener('DOMContentLoaded', function() {
    // Отображаем данные ученика
    document.getElementById('studentNameDisplay').textContent =
        `${currentStudent.name} ${currentStudent.surname} (${currentStudent.class})`;

    document.getElementById('profileName').textContent =
        `${currentStudent.name} ${currentStudent.surname}`;

    document.getElementById('profileClass').textContent = currentStudent.class;
    document.getElementById('profileId').textContent = currentStudent.id;

    loadStudentQuestions();
});

// Загрузка вопросов ученика
function loadStudentQuestions() {
    // В реальном приложении здесь был бы fetch запрос к API
    const questions = JSON.parse(localStorage.getItem('studentQuestions')) || [];
    const studentQuestions = questions.filter(q => q.studentId === currentStudent.id);

    const messagesContainer = document.getElementById('messagesContainer');
    const noMessages = document.getElementById('noMessages');

    if (studentQuestions.length === 0) {
        noMessages.style.display = 'block';
        return;
    }

    noMessages.style.display = 'none';
    messagesContainer.innerHTML = '';

    // Сортируем вопросы по дате (новые сверху)
    studentQuestions.sort((a, b) => new Date(b.date) - new Date(a.date));

    studentQuestions.forEach(question => {
        const messageDiv = document.createElement('div');
        messageDiv.className = `message ${question.sender === 'student' ? 'message-student' : 'message-teacher'}`;

        let statusBadge = '';
        if (question.status === 'pending') {
            statusBadge = '<span class="status-badge status-pending">Ожидает ответа</span>';
        } else if (question.status === 'answered') {
            statusBadge = '<span class="status-badge status-answered">Ответ получен</span>';
        }

        messageDiv.innerHTML = `
            <div class="message-header">
                <span class="message-sender">${question.sender === 'student' ? 'Вы' : 'Преподаватель'}</span>
                <span class="message-time">${formatDate(question.date)}</span>
            </div>
            <div class="message-content">${question.text}</div>
            ${statusBadge}
            ${question.reply ? `<div class="reply-display"><strong>Ответ преподавателя:</strong><br>${question.reply}</div>` : ''}
        `;

        messagesContainer.appendChild(messageDiv);
    });
}

// Отправка вопроса
function sendQuestion() {
    const questionInput = document.getElementById('questionInput');
    const questionText = questionInput.value.trim();

    if (!questionText) {
        alert('Пожалуйста, введите текст вопроса');
        return;
    }

    // В реальном приложении здесь был бы fetch запрос к API
    const questions = JSON.parse(localStorage.getItem('studentQuestions')) || [];

    const newQuestion = {
        id: Date.now(),
        studentId: currentStudent.id,
        studentName: `${currentStudent.name} ${currentStudent.surname}`,
        studentClass: currentStudent.class,
        studentLogin: currentStudent.login,
        text: questionText,
        sender: 'student',
        date: new Date().toISOString(),
        status: 'pending',
        reply: null
    };

    questions.push(newQuestion);
    localStorage.setItem('studentQuestions', JSON.stringify(questions));

    questionInput.value = '';
    loadStudentQuestions();

    alert('Ваш вопрос отправлен преподавателю!');
}

// Очистка поля вопроса
function clearQuestion() {
    if (confirm('Очистить текст вопроса?')) {
        document.getElementById('questionInput').value = '';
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