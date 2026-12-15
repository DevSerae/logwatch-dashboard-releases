import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import './lib/errors';
import { App } from './App';
import { Login } from './pages/Login';

const signIn = location.pathname === '/login';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {signIn ? <Login /> : <BrowserRouter><App /></BrowserRouter>}
  </StrictMode>,
);
