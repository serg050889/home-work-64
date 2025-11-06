const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const path = require('path');
const bcrypt = require('bcrypt');

const { createUser, findByEmail, findById } = require('./users');

const app = express();
const PORT = process.env.PORT || 3000;

// Body parser
app.use(bodyParser.urlencoded({ extended: false }));

// Статические файлы
app.use('/public', express.static(path.join(__dirname, 'public')));

// Сессии (in-memory — только для разработки)
app.use(session({
    secret: 'keyboard cat replace-me',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false // В продакшн: true (и HTTPS)
    }
}));

// Passport
app.use(passport.initialize());
app.use(passport.session());

passport.use(new LocalStrategy({ usernameField: 'email' }, async (email, password, done) => {
    try {
        const user = findByEmail(email);
        if (!user) return done(null, false, { message: 'Неверный email или пароль' });
        const match = await bcrypt.compare(password, user.password);
        if (!match) return done(null, false, { message: 'Неверный email или пароль' });
        return done(null, user);
    } catch (err) {
        return done(err);
    }
}));

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
    const user = findById(id);
    if (!user) return done(null, false);
    done(null, user);
});

// --- Маршруты ---

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'views', 'index.html')));
app.get('/register', (req, res) => res.sendFile(path.join(__dirname, 'views', 'register.html')));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'views', 'login.html')));

// Регистрация
app.post('/register', async (req, res) => {
    const { email, password, name } = req.body;
    if (!email || !password) return res.status(400).send('Email и пароль обязательны');
    if (findByEmail(email)) return res.status(400).send('Пользователь уже существует');
    await createUser({ email, password, name });
    res.redirect('/login');
});

// Вход
app.post('/login', passport.authenticate('local', {
    successRedirect: '/protected',
    failureRedirect: '/login'
}));

// Выход
app.get('/logout', (req, res, next) => {
    req.logout(function (err) {
        if (err) return next(err);
        res.redirect('/');
    });
});

// Middleware для защиты маршрутов
function ensureAuthenticated(req, res, next) {
    if (req.isAuthenticated && req.isAuthenticated()) return next();
    res.redirect('/login');
}

// Защищённый маршрут
app.get('/protected', ensureAuthenticated, (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'protected.html'));
});

app.listen(PORT, () => console.log(`Server started on http://localhost:${PORT}`));
