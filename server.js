const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();

// Configuración para web
app.use(cors({
  origin: ['http://localhost:3000', 'https://tudominio.com'], // Cambia por tu frontend
  credentials: true
}));

app.use(express.json());

// "Base de datos" en memoria (en producción usarías MongoDB)
let users = [
  {
    id: 1,
    nombre: "Admin Principal",
    email: "admin@taskflow.com",
    password: "$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi", // password
    telefono: "+34123456789",
    rol: "admin",
    activo: true
  }
];

const JWT_SECRET = process.env.JWT_SECRET || 'clave_secreta_desarrollo';
const PORT = process.env.PORT || 3000;

// ==================== FUNCIONES ====================
const generateId = () => Date.now();
const hashPassword = async (password) => {
  const salt = await bcrypt.genSalt(10);
  return await bcrypt.hash(password, salt);
};
const generateToken = (userId) => {
  return jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: '30d' });
};

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ success: false, message: 'Token requerido' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = users.find(user => user.id === decoded.id);
    next();
  } catch (error) {
    return res.status(401).json({ success: false, message: 'Token inválido' });
  }
};

// ==================== RUTAS ====================

// Ruta de prueba
app.get('/', (req, res) => {
  res.json({ 
    message: '🚀 TaskFlow API funcionando!',
    endpoints: {
      auth: '/api/auth/login, /api/auth/register',
      users: '/api/users'
    }
  });
});

// REGISTRO
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nombre, email, telefono, password } = req.body;

    if (!nombre || !email || !telefono || !password) {
      return res.status(400).json({
        success: false,
        message: 'Todos los campos son obligatorios'
      });
    }

    const userExists = users.find(user => user.email === email);
    if (userExists) {
      return res.status(400).json({
        success: false,
        message: 'El usuario ya existe'
      });
    }

    const hashedPassword = await hashPassword(password);
    const newUser = {
      id: generateId(),
      nombre,
      email,
      telefono,
      password: hashedPassword,
      rol: 'trabajador',
      activo: true
    };

    users.push(newUser);
    const token = generateToken(newUser.id);

    res.status(201).json({
      success: true,
      message: 'Usuario registrado correctamente',
      token,
      user: {
        id: newUser.id,
        nombre: newUser.nombre,
        email: newUser.email,
        rol: newUser.rol
      }
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error en el servidor'
    });
  }
});

// LOGIN
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email y contraseña son obligatorios'
      });
    }

    const user = users.find(u => u.email === email && u.activo);
    
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Credenciales incorrectas'
      });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        message: 'Credenciales incorrectas'
      });
    }

    const token = generateToken(user.id);

    res.json({
      success: true,
      message: 'Login exitoso',
      token,
      user: {
        id: user.id,
        nombre: user.nombre,
        email: user.email,
        rol: user.rol
      }
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error en el servidor'
    });
  }
});

// OBTENER USUARIO ACTUAL
app.get('/api/auth/me', authenticate, (req, res) => {
  res.json({
    success: true,
    user: {
      id: req.user.id,
      nombre: req.user.nombre,
      email: req.user.email,
      rol: req.user.rol
    }
  });
});

// OBTENER TODOS LOS USUARIOS
app.get('/api/users', authenticate, (req, res) => {
  if (req.user.rol !== 'admin') {
    return res.status(403).json({
      success: false,
      message: 'No tienes permisos'
    });
  }

  const usersWithoutPasswords = users.map(user => ({
    id: user.id,
    nombre: user.nombre,
    email: user.email,
    telefono: user.telefono,
    rol: user.rol,
    activo: user.activo
  }));

  res.json({
    success: true,
    data: usersWithoutPasswords
  });
});

// CREAR USUARIO
app.post('/api/users', authenticate, async (req, res) => {
  if (req.user.rol !== 'admin') {
    return res.status(403).json({
      success: false,
      message: 'Solo administradores'
    });
  }

  try {
    const { nombre, email, telefono, password, rol } = req.body;

    if (!nombre || !email || !telefono || !password) {
      return res.status(400).json({
        success: false,
        message: 'Todos los campos son obligatorios'
      });
    }

    const userExists = users.find(user => user.email === email);
    if (userExists) {
      return res.status(400).json({
        success: false,
        message: 'El usuario ya existe'
      });
    }

    const hashedPassword = await hashPassword(password);
    const newUser = {
      id: generateId(),
      nombre,
      email,
      telefono,
      password: hashedPassword,
      rol: rol || 'trabajador',
      activo: true
    };

    users.push(newUser);

    res.status(201).json({
      success: true,
      message: 'Usuario creado correctamente',
      data: {
        id: newUser.id,
        nombre: newUser.nombre,
        email: newUser.email,
        rol: newUser.rol
      }
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error en el servidor'
    });
  }
});

app.listen(PORT, () => {
  console.log(` API funcionando en puerto ${PORT}`);
  console.log(` Accesible desde la web`);
});