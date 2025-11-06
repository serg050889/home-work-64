
const bcrypt = require('bcrypt');


let users = [];
let idCounter = 1;


async function createUser({email, password, name}){
    const hashed = await bcrypt.hash(password, 10);
    const user = { id: idCounter++, email, password: hashed, name };
    users.push(user);
    return user;
}


function findByEmail(email){
    return users.find(u => u.email === email);
}


function findById(id){
    return users.find(u => u.id === id);
}


module.exports = { createUser, findByEmail, findById };