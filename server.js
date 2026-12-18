const express = require('express');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = 3000;

// Clave secreta para firmar el token (en proyectos reales va en un archivo .env)
const SECRET_KEY = 'clave_secreta_super_segura';

// Middlewares necesarios
app.use(express.json());
app.use(cookieParser());

// 1. Ruta para iniciar sesión, generar el JWT y enviarlo en la cookie
app.post('/login', (req, res) => {
  // Simulamos un usuario (en la vida real aquí validas en la base de datos)
  const usuario = {
    id: 1,
    nombre: 'Kenny',
    rol: 'estudiante'
  };

  // Generar el JWT con expiración de 1 hora
  const token = jwt.sign(usuario, SECRET_KEY, { expiresIn: '1h' });

  // Enviar el token en una cookie httpOnly
  res.cookie('token', token, {
    httpOnly: true,      // Impide que JavaScript del navegador lea la cookie (seguridad XSS)
    secure: false,       // Ponlo en 'true' solo cuando uses HTTPS en producción
    sameSite: 'strict',  // Protege contra ataques CSRF
    maxAge: 3600000      // 1 hora en milisegundos
  });

  res.json({ mensaje: 'Login exitoso, cookie enviada' });
});

// 2. Ruta protegida para comprobar que la cookie llega y es válida
app.get('/perfil', (req, res) => {
  // Extraer el token de las cookies
  const token = req.cookies.token;

  if (!token) {
    return res.status(401).json({ error: 'Acceso denegado: no hay token' });
  }

  try {
    // Verificar y decodificar el token
    const datosVerificados = jwt.verify(token, SECRET_KEY);
    res.json({
      mensaje: 'Acceso concedido',
      usuario: datosVerificados
    });
  } catch (error) {
    return res.status(403).json({ error: 'Token inválido o expirado' });
  }
});

// 3. Ruta para cerrar sesión (borrar la cookie)
app.post('/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ mensaje: 'Sesión cerrada' });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
