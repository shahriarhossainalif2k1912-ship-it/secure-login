// firebase.js

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js";
import {
  getAuth,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail
} from "https://www.gstatic.com/firebasejs/10.12.0/firebase-auth.js";

const firebaseConfig = {
  apiKey: "AIzaSyAcrLqXzJjjGMqSimWn4MicH6ikuVF3sIQ",
  authDomain: "login-system-33f22.firebaseapp.com",
  projectId: "login-system-33f22",
  storageBucket: "login-system-33f22.firebasestorage.app",
  messagingSenderId: "623903983038",
  appId: "1:623903983038:web:12ce1f426d897b6e72a5ef"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

export {
  auth,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail
};