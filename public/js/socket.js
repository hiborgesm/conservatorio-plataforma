// socket.js - Socket Manager
function joinCourseRooms() {
 if (!socket || !socket.connected) return;
 apiCall('/api/courses').then(courses => {
 courses.forEach(course => socket.emit('join-course', course._id));
 }).catch(err => console.error('Error al unirse a salas:', err));
}
if (socket) {
 socket.on('connect', joinCourseRooms);
 socket.on('reconnect', joinCourseRooms);
}
