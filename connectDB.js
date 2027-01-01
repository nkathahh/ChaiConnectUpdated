let mysql=require('mysql');
const config=require('./config');
let connection =  mysql.createConnection(config.db);
connection.connect(function(err){
    if(err) throw err;
    console.log("Connected to the database successfully");
});