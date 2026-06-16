from flask import Flask,request,redirect,url_for,jsonify,session
from flask_cors import CORS
from flask_session import Session #security layer
from flask_bcrypt import Bcrypt
import re
import uuid
from otp import genotp
from cmail import send_mail
from stoken import endata,dndata
from datetime import timedelta
from werkzeug.utils import secure_filename #used to check secure file name or not
import os
import razorpay
client=razorpay.Client(auth=('rzp_test_SzppdEzy51SPYd','ZXV3p1lSRtZFXpt9wXac4kI8'))
from mysql.connector import (connection) #used to connect Mysql server
mydb = connection.MySQLConnection(user='root',host='localhost',password='Vrsec123#',database='ecom28db')
app=Flask(__name__)
app.permanent_session_lifetime = timedelta(days=1)
CORS(app,supports_credentials=True)
app.secret_key='code123'
app.config['SESSION_TYPE']='filesystem'
app.config['SESSION_COOKIE_SECURE']=True
app.config['SESSION_COOKIE_HTTPONLY']=True
app.config['SESSION_COOKIE_SAMESITE']='None'
Session(app)
#upload folder creation in static dynamically
BASE_DIR=os.path.abspath(os.path.dirname(__file__)) #returns app directory path
UPLOAD_FOLDER=os.path.join(BASE_DIR,'static','uploads')
os.makedirs(UPLOAD_FOLDER,exist_ok=True)
ALLOWED_EXTENSIONS={'png','jpg','jpeg','gif','webp','jif'}
MAX_CONTENT_LENGTH=16*1024*1024 #16MB
app.config['UPLOAD_FOLDER']=UPLOAD_FOLDER
bcrypt=Bcrypt(app)
@app.route('/api/admin/register',methods=['POST'])
def admincreate():
    try:
        data=request.get_json()
        if not data:
            print(data)
            return jsonify({'Status':'failed','message':'No input data'}),400
        admin_name=data.get('username','').strip()
        admin_email=data.get('useremail','').strip()
        admin_password=data.get('userpassword','').strip()
        admin_adress=data.get('useradress','').strip()
        admin_phone=data.get('userphone','').strip()
        admin_agree=data.get('useragree')
        #validation
        if not admin_name:
            return jsonify({'status':'failed','message':'Username requires'}),400
        email_pattern=r'^[\w\.-]+@[\w\.-]+\.\w+$'
        if not re.match(email_pattern,admin_email):
            return jsonify({'status':'failed','message':'Invalid email'}),400
        try:
            mydb.ping(reconnect=True)
            cursor=mydb.cursor(buffered=True)
            cursor.execute("select count(*) from admindata where admin_useremail=%s",[admin_email])
            email_exists=cursor.fetchone()[0]
            if email_exists >0:
                return jsonify({'status':'failed','message':'Email already registered'}),400
        except Exception as e:
            print('mysql error:',str(e))
            return jsonify({'status':'failed','message':str(e)}),500
        if len(admin_password)<6:
            return jsonify({'status':'failed','message':'Password Too Short'}),400
        #hash value for password encryption
        hashed_password=bcrypt.generate_password_hash(admin_password).decode('utf-8')
        gotp=genotp()
        admindata={'admin_username':admin_name,'admin_useremail':admin_email,
        'admin_userpassword':hashed_password,'admin_adress':admin_adress,
        'admin_phone':admin_phone,'admin_agree':admin_agree,'admin_otp':gotp}
        subject='OTP for Admin Registration'
        body=f''' hello admin,
                  Your OTP is : {gotp}
                  This OTP is valid for 5 minutes.
                  BUYROUTE TEAM'''
        send_mail(to=admin_email,subject=subject,body=body)
        token=endata(admindata)
        return jsonify({'status':'success',
                        'message':'OTP Sent Successfully',
                        'token':token}),200
    except Exception as e:
        print ('Error occurs:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    
@app.route('/api/admin/verify-otp',methods=['POST'])    
def adminotpverify():
    cursor=None
    try:
        data=request.get_json()
        if not data:
            return jsonify({'status':'failed','message':'Username requires'}),400
        userotp=data.get('otp')
        token=data.get('token')
        if not userotp or not token:
            return jsonify({'status':'failed','message':'OTP and token are required'}),400
        # decrypt token safely
        try:
            admin_details=dndata(token)
        except Exception as e:
            return jsonify({'status':'failed','message':'Invalid or expired token'}),400
        #otp verification
        if str(userotp)!=str(admin_details['admin_otp']):
            return jsonify({'status':'failed','message':'Invalid OTP'}),400
        # reconnect automatically if mysql connection is lost
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute("select count(*) from admindata where admin_useremail=%s",
        [admin_details['admin_useremail']])
        email_exists=cursor.fetchone()[0]
        if email_exists >0:
            return jsonify({'status':'failed','message':'Email already registered'}),400
        cursor.execute('insert into admindata(adminid,admin_username,admin_useremail,admin_address,admin_password,admin_phoneno,admin_agree) values(uuid_to_bin(uuid()),%s,%s,%s,%s,%s,%s)',[admin_details['admin_username'],admin_details['admin_useremail'],admin_details['admin_adress'],admin_details['admin_userpassword'],admin_details['admin_phone'],admin_details['admin_agree']])
        mydb.commit()
        return jsonify({'status':'success','message':'Admin registered successfully'}),400
    except Exception as e:
        mydb.rollback()
        print('Error occurs:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/admin/login',methods=['POST'])
def adminlogin():
    cursor=None
    try:
        data=request.get_json()
        if not data:
            return jsonify({'status':'failed','message':'No input data'}),400
        login_email=data.get('email','').strip()
        login_password=data.get('password','').strip()
        if not login_email or not login_password:
            return jsonify({'status':'failed','message':'Email and password are required'}),400
        # reconnect automatically if mysql connection is lost
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('select bin_to_uuid(adminid),admin_username,admin_useremail,admin_password from admindata where admin_useremail=%s',[login_email])
        admin_data=cursor.fetchone()
        if not admin_data:
            return jsonify({'status':'failed','message':'Invalid email'}),404
        adminid=admin_data[0]
        adminname=admin_data[1]
        adminemail=admin_data[2]
        stored_password=admin_data[3]
        if not bcrypt.check_password_hash(stored_password,login_password):
            return jsonify({'status':'failed','message':'Invalid password'}),401
        session.permanent=True
        session['adminid']=adminid
        session['adminemail']=adminemail
        return jsonify({'status':'success','message':'Login successful','admin':
        {'adminid':adminid,'adminname':adminname,'adminemail':adminemail}}),200
    except Exception as e:
        print('mysql error:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/admin/dashboard',methods=['GET'])
def admindashboard():
    try:
        #session validation
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'please login first'}),401
        return jsonify({'status':'success','message':'Welcome to Admin Dashboard',
        'admin':{'adminid':session.get('adminid'),'adminemail':session.get('adminemail')}}),200
    except Exception as e:
        print('Error occurs:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    

def allowed_file(filename:str)->bool:
    return ("." in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS)

@app.route('/api/admin/add-item',methods=['POST'])    
def additem():
    save_path=None
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'please login first'}),401
        item_name=request.form.get('title','').strip()
        item_description=request.form.get('Description','').strip()
        item_about=request.form.get('About_item','').strip()
        item_quantity=request.form.get('quantity','').strip()
        item_price=request.form.get('price','').strip()
        item_category=request.form.get('category','').strip()
        #form validation
        if not item_name:
            return jsonify({'status':'failed','message':'Item name is required'}),400
        try:
            item_price=float(item_price)
            item_quantity=int(item_quantity)
        except ValueError:
            return jsonify({'status':'failed','message':'Invalid price or quantity'}),400
        item_filedata=request.files.get('file')
        if not item_filedata:
            return jsonify({'status':'failed','message':'Item image is required'}),400
        filename=item_filedata.filename
        if not allowed_file(filename):
            return jsonify({'status':'failed','message':'Invalid file type'}),400
        if not item_filedata.mimetype.startswith('image/'):
            return jsonify({'status':'failed','message':'Invalid image'}),400
        orig_secure=secure_filename(filename) #removes extra / spaces
        ext=os.path.splitext(orig_secure)[1] #returns file extension
        filename=genotp()+ext #generates unique file name using otp
        save_path=os.path.join(app.config['UPLOAD_FOLDER'],filename) 
        item_filedata.save(save_path) #stores image  in savepath
        # reconnect automatically if mysql connection is lost
        adminid=session.get('adminid')
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('''insert into items(itemid,item_name,item_description,item_about,quantity,price,category,item_filename,added_by)
        values(uuid_to_bin(uuid()),%s,%s,%s,%s,%s,%s,%s,uuid_to_bin(%s))''',
        [item_name,item_description,item_about,item_quantity,item_price,item_category,filename,adminid])
        mydb.commit()
        return jsonify({'status':'success','message':'Item added successfully','image':url_for('static', filename=f'uploads/{filename}',_external=True)}),200    
    except Exception as e:
        mydb.rollback()
        print('ADD ITEM Error:',str(e))
        if save_path and os.path.exists(save_path):
            os.remove(save_path) #removes file if error occurs after saving
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/admin/items',methods=['GET'])            
def viewallitems():
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'please login first'}),401
        adminid=session.get('adminid')
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('''select bin_to_uuid(itemid),item_name,item_description,item_about,price,quantity,category,
        item_filename,created_at from items where added_by=uuid_to_bin(%s)''',[adminid])
        allitems_data=cursor.fetchall()
        products=[]
        for item in allitems_data:
            products.append({'itemid':item[0],
                             'itemname':item[1],
                             'item_desc':item[2],
                             'item_about':item[3],
                             'price':float(item[4]),
                             'quantity':item[5],
                             'category':item[6],
                             'image':url_for('static', filename=f'uploads/{item[7]}',_external=True),})
        return jsonify({'status':'success','products':products}),200
    except Exception as e:
        print('VIEW ITEMS Error:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/admin/item/<itemid>',methods=['GET'])
def viewitem(itemid):
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'pls login first'}),401
        try:
            uuid.UUID(itemid)
        except ValueError:
            return jsonify({'status':'failed','message':'Invalid item ID'}),400
        adminid=session.get('adminid')
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('''select bin_to_uuid(itemid),item_name,item_description,item_about,price,quantity,category,item_filename,created_at from items where added_by=uuid_to_bin(%s) and itemid=uuid_to_bin(%s)''',[adminid,itemid])
        item_data=cursor.fetchone()
        if not item_data:
            return jsonify({'status':'failed','message':'Item not found'}),404
        products={'itemid':item_data[0],
                'item_name':item_data[1],
                'item_desc':item_data[2],
                'item_about':item_data[3],
                'price':float(item_data[4]),
                'quantity':item_data[5],
                'category':item_data[6],
                'image':url_for('static', filename=f'uploads/{item_data[7]}',_external=True),
                # 'created_at':item_data[8].isoformat()
            }
        return jsonify({'status':'success','products':products}),200
    except Exception as e:
        print("VIEW ITEMS ERROR:",str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()     

@app.route('/api/admin/delete-item/<itemid>',methods=['DELETE'])
def deleteitem(itemid):
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'pls login first'}),401
        try:
            uuid.UUID(itemid)
        except ValueError:
            return jsonify({'status':'failed','message':'Invalid item ID'}),400
        adminid=session.get('adminid')
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('''select bin_to_uuid(itemid),item_name,item_description,item_about,price,quantity,category,item_filename,created_at from items where added_by=uuid_to_bin(%s) and itemid=uuid_to_bin(%s)''',[adminid,itemid])
        item_data=cursor.fetchone()
        if not item_data:
            return jsonify({'status':'failed','message':'Item not found'}),404
        image_name=item_data[7]
        remove_path=os.path.join(app.config['UPLOAD_FOLDER'],image_name)
        #delete item in db
        cursor.execute('''delete from items where itemid=uuid_to_bin(%s) and added_by=uuid_to_bin(%s)''',[itemid,adminid])
        mydb.commit()
        #delete image file
        if os.path.exists(remove_path):
            os.remove(remove_path)
        return jsonify({'status':'success','message':'Item deleted successfully'}),200
    except Exception as e:
        mydb.rollback()
        print("DELETE ITEMS ERROR:",str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()     

@app.route('/api/admin/update-item/<itemid>',methods=['PUT'])
def updateitem(itemid):
    new_image_path=None
    old_image_path=None
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'pls login first'}),401
        # validate uuid
        try:
            uuid.UUID(itemid)
        except ValueError:
            return jsonify({'status':'failed','message':'Invalid itemid'}),400    
        # receive from data
        updateditem_name=request.form.get('title','').strip()
        updateditem_description=request.form.get('Description','').strip()
        updateditem_about=request.form.get('About_item','').strip()
        updateditem_quantity=request.form.get('quantity','').strip()
        updateditem_price=request.form.get('price','').strip()
        updateditem_category=request.form.get('category','').strip()
        # form validation
        if not updateditem_name:
            return jsonify({'status':'failed','message':'Item name is required'}),400
        try:
            updateditem_price=float(updateditem_price)
            updateditem_quantity=int(updateditem_quantity)
        except ValueError:
            return jsonify({'status':'failed','message':'Invalid price or quantity'}),400
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        adminid=session.get('adminid')
        # fetching existing item data
        cursor.execute('''select bin_to_uuid(itemid),item_name,item_description,item_about,price,quantity,category,item_filename,created_at from items where added_by=uuid_to_bin(%s) and itemid=uuid_to_bin(%s)''',[adminid,itemid])
        item_data=cursor.fetchone()
        if not item_data:
            return jsonify({'status':'failed','message':'Item not found'}),404
        old_image=item_data[7]
        filename=old_image
        updateditem_filedata=request.files.get('file')
        # new image uploade
        if updateditem_filedata:
            uploaded_filename=updateditem_filedata.filename
            if not allowed_file(uploaded_filename):
                return jsonify({'status':'failed','message':'Only jpg, jpeg, png , gif ,webp files are allowed'}),400
            if not updateditem_filedata.mimetype.startswith('image/'):
                return jsonify({'status':'failed','message':'Invalid image file'}),404
            orig_secure=secure_filename(uploaded_filename)
            ext=os.path.splitext(orig_secure)[1]
            # generating new filename
            filename=genotp()+ext
            # save new image
            new_image_path=os.path.join(app.config['UPLOAD_FOLDER'],filename)
            updateditem_filedata.save(new_image_path)
            # old image path
            old_image_path=os.path.join(app.config['UPLOAD_FOLDER'],old_image)
        # update item in db
        cursor.execute('''update items set item_name=%s,item_description=%s,item_about=%s,
        price=%s,quantity=%s,category=%s,item_filename=%s where itemid=uuid_to_bin(%s) and added_by=uuid_to_bin(%s)''',
        [updateditem_name,updateditem_description,updateditem_about,updateditem_price,updateditem_quantity,
         updateditem_category,filename,itemid,adminid])
        mydb.commit()
        mydb.close()
        # delete old image after db success
        if (updateditem_filedata and old_image_path and os.path.exists(old_image_path)):
            os.remove(old_image_path)
        return jsonify({
            'status':'success',
            'message':'Item updated successfully',
            'image':url_for('static', filename=f'uploads/{filename}',_external=True)
        }),200    
    except Exception as e:
        mydb.rollback()
        print("UPDATE ITEM ERROR:",str(e))
        # remove new image if error occurs after saving
        if new_image_path and os.path.exists(new_image_path):
            os.remove(new_image_path)
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/admin/profile-update',methods=['PUT'])
def adminprofileupdate():
    new_image_path=None
    old_image_path=None
    cursor=None
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'pls login First'}),401
        #receive form data
        updated_adminname=request.form.get('adminname','').strip()
        updated_adminaddress=request.form.get('address','').strip()
        updated_adminphone=request.form.get('ph_no','').strip()
        #validation
        if not updated_adminname:
            return jsonify({'status':'failed','message':'Name Required'}),400
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        # fetching existing admin data
        adminid=session.get('adminid')
        cursor.execute('''select adminid,admin_username,admin_phoneno,admin_address,admin_filename
        from admindata where adminid=uuid_to_bin(%s)''',[adminid])
        admin_data=cursor.fetchone()
        if not admin_data:
            return jsonify({'status':'failed','message':'Admin not found'}),404
        old_image=admin_data[4]
        updated_adminprofile=request.files.get('file','')
        # default old image
        filename=old_image
        # if new image upload
        if updated_adminprofile:
            uploaded_filename=updated_adminprofile.filename
            if not allowed_file(uploaded_filename):
                return jsonify({'status':'failed','message':'Only jpg, jpeg, png , gif ,webp files are allowed'}),400
            if not updated_adminprofile.mimetype.startswith('image/'):
                return jsonify({'status':'failed','message':'Invalid image file'}),404
            orig_secure=secure_filename(uploaded_filename)
            ext=os.path.splitext(orig_secure)[1]
            # generating new filename
            filename=genotp()+ext
            # save new image
            new_image_path=os.path.join(app.config['UPLOAD_FOLDER'],filename)
            updated_adminprofile.save(new_image_path)
            # old image path
            if old_image:
                old_image_path=os.path.join(app.config['UPLOAD_FOLDER'],old_image)
        # update admin data in data base
        cursor.execute('''update admindata set admin_username=%s,admin_address=%s,admin_phoneno=%s,
        admin_filename=%s where adminid=uuid_to_bin(%s)''',
        [updated_adminname,updated_adminaddress,updated_adminphone,filename,adminid])  
        mydb.commit()
        mydb.close()
        # delete old image after db success
        if (updated_adminprofile and old_image_path and os.path.exists(old_image_path)):
            os.remove(old_image_path)
        return jsonify({'status':'success','message':'admin profile updated successfully','prifile_image':url_for('static',filename=f'uploads/{filename}',_external=True)}),200
    except Exception as e:
        mydb.rollback()
        print("UPDATE admin ERROR:",str(e))
        # remove newly uploaded image if error occurs after saving
        if new_image_path and os.path.exists(new_image_path):
            os.remove(new_image_path)
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()   

@app.route('/api/admin/logout',methods=['POST'])
def adminlogout():
    try:
        if 'adminid' not in session:
            return jsonify({'status':'failed','message':'pls login first'}),401
        # clear compleate session 
        session.clear()
        return jsonify({'status':'success','message':'Logout successful'}),200
    except Exception as e:
        return jsonify({'status':'failed','message':str(e)}),500
    
@app.route('/api/user/register', methods=['POST'])
def userregister():
    cursor = None
    try:
        data = request.get_json()

        if not data:
            return jsonify({
                'status': 'failed',
                'message': 'No input data'
            }), 400

        username = data.get('username', '').strip()
        useremail = data.get('useremail', '').strip()
        userpassword = data.get('userpassword', '').strip()
        useraddress = data.get('useraddress', '').strip()
        usergender = data.get('usergender', '').strip().lower()
        userphone = data.get('userphone', '').strip()

        if not username:
            return jsonify({
                'status': 'failed',
                'message': 'Username required'
            }), 400

        email_pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
        if not re.match(email_pattern, useremail):
            return jsonify({
                'status': 'failed',
                'message': 'Invalid email'
            }), 400
        if usergender not in ['male', 'female', 'others']:
            return jsonify({
                'status': 'failed',
                'message': 'Invalid gender'
            }), 400
        if not userphone.isdigit() or len(userphone) != 10:
            return jsonify({
                'status': 'failed',
                'message': 'Invalid phone number'
            }), 400
        if len(userpassword) < 6:
            return jsonify({
                'status': 'failed',
                'message': 'Password too short'
            }), 400
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        cursor.execute(
            'select count(*) from userdata where useremail=%s',
            [useremail]
        )
        if cursor.fetchone()[0] > 0:
            return jsonify({
                'status': 'failed',
                'message': 'Email already registered'
            }), 400
        hashed_password = bcrypt.generate_password_hash(userpassword)
        otp = genotp()
        userdata = {
            'username': username,
            'useremail': useremail,
            'userpassword': hashed_password.decode('utf-8'),
            'useraddress': useraddress,
            'usergender': usergender,
            'userphone': userphone,
            'otp': otp
        }
        subject = 'User Registration Verification'
        body = f'''
Hello User,

Your OTP is: {otp}

This OTP is valid for 5 minutes.

BUYROUTE Team
'''
        send_mail(
            to=useremail,
            subject=subject,
            body=body
        )
        token = endata(userdata)
        return jsonify({
            'status': 'success',
            'message': 'OTP sent successfully',
            'token': token
        }), 200
    except Exception as e:
        return jsonify({
            'status': 'failed',
            'message': str(e)
        }), 500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/user/verify-otp', methods=['POST'])
def userotpverify():
    cursor = None

    try:
        data = request.get_json()

        if not data:
            return jsonify({
                'status': 'failed',
                'message': 'No input data'
            }), 400

        otp = data.get('otp')
        token = data.get('token')

        if not otp or not token:
            return jsonify({
                'status': 'failed',
                'message': 'OTP and token required'
            }), 400

        try:
            user_details = dndata(token)
        except:
            return jsonify({
                'status': 'failed',
                'message': 'Invalid or expired token'
            }), 400

        if str(otp) != str(user_details['otp']):
            return jsonify({
                'status': 'failed',
                'message': 'Invalid OTP'
            }), 400
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        cursor.execute(
            'select count(*) from userdata where useremail=%s',
            [user_details['useremail']]
        )
        if cursor.fetchone()[0] > 0:
            return jsonify({
                'status': 'failed',
                'message': 'Email already registered'
            }), 400

        cursor.execute('''
            insert into userdata(
                userid,
                username,
                useremail,
                userpassword,
                useraddress,
                usergender,
                userphone
            )
            values(
                uuid_to_bin(uuid()),
                %s,%s,%s,%s,%s,%s
            )
        ''', [
            user_details['username'],
            user_details['useremail'],
            user_details['userpassword'],
            user_details['useraddress'],
            user_details['usergender'],
            user_details['userphone']
        ])
        mydb.commit()
        return jsonify({
            'status': 'success',
            'message': 'User registered successfully'
        }), 200
    except Exception as e:
        mydb.rollback()
        return jsonify({
            'status': 'failed',
            'message': str(e)
        }), 500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/user/login', methods=['POST'])
def userlogin():
    cursor = None
    try:
        data = request.get_json()
        if not data:
            return jsonify({'status': 'failed','message': 'No input data'}), 400
        email = data.get('email', '').strip()
        password = data.get('password', '').strip()
        if not email or not password:
            return jsonify({'status': 'failed','message': 'Email and password required'}), 400
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        cursor.execute('''select bin_to_uuid(userid),username,useremail,userpassword from userdatawhere useremail=%s''', [email])
        user = cursor.fetchone()
        if not user:
            return jsonify({'status': 'failed','message': 'Invalid email'}), 404
        userid = user[0]
        username = user[1]
        useremail = user[2]
        stored_password = user[3]
        if not bcrypt.check_password_hash(stored_password,password):
            return jsonify({'status': 'failed','message': 'Invalid password'}), 401
        session.permanent = True
        session['userid'] = userid
        session['useremail'] = useremail
        return jsonify({
            'status': 'success',
            'message': 'Login successful',
            'user': {'userid': userid,'username': username,'useremail': useremail}}), 200
    except Exception as e:
        return jsonify({'status': 'failed','message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/cart/add', methods=['POST'])
def addcart():
    cursor = None
    try:
        #login check
        if 'userid' not in session:
            return jsonify({'status': 'failed','message': 'Please login first'}), 401
        data = request.get_json()
        if not data:
            return jsonify({'status': 'failed','message': 'No input data'}), 400
        itemid = data.get('itemid')
        quantity = int(data.get('quantity', 1))
        if not itemid:
            return jsonify({'status': 'failed','message': 'Item ID required'}), 400
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        userid = session.get('userid')
        #check if item exists
        cursor.execute('''
            select quantity from items where itemid=uuid_to_bin(%s)''', [itemid])
        item_quantity = cursor.fetchone()
        if not item_quantity:
            return jsonify({'status': 'failed','message': 'Item not found'}), 404
        available_stock = item_quantity[0]
        if quantity > available_stock:
            return jsonify({'status': 'failed','message': 'Insufficient stock'}), 400
        #check if item already in cart
        cursor.execute('''select quantity from cart where userid=uuid_to_bin(%s) and itemid=uuid_to_bin(%s)''', [userid, itemid])
        existing_cart = cursor.fetchone()
        #update quantity
        if existing_cart:
            new_quantity = existing_cart[0] + quantity
            if new_quantity > available_stock:
                return jsonify({'status': 'failed','message': 'Insufficient stock'}), 400
            cursor.execute('''update cart set quantity=%s where itemid=uuid_to_bin(%s) and userid=uuid_to_bin(%s)''', [new_quantity, itemid, userid])
            message= 'Cart updated successfully'
        else:
            cursor.execute('''insert into cart(cartid,itemid,userid,quantity) values(uuid_to_bin(uuid()),uuid_to_bin(%s),uuid_to_bin(%s),%s)''', [itemid, userid, quantity])
            message= 'Item added to cart successfully'
        mydb.commit()
        return jsonify({'status': 'success','message': message}), 200
    except Exception as e:
        mydb.rollback()
        print("MYSQL Error:", str(e))
        return jsonify({'status': 'failed','message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
            
@app.route('/api/cart/view', methods=['GET'])
def viewcart():
    cursor = None
    try:
        if 'userid' not in session:
            return jsonify({'status': 'failed','message': 'Please login first'}), 401
        #reconnect automatically if mysql connection lost
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        userid = session.get('userid')
        cursor.execute('''select bin_to_uuid(i.itemid),i.item_name,i.price,c.quantity,i.category,i.item_filename from cart c inner join items i on c.itemid=i.itemid where c.userid=uuid_to_bin(%s)''', [userid])
        cart_items = cursor.fetchall() #list tuples
        #empty cart check
        if not cart_items:
            return jsonify({'status': 'failed','message': 'cart is empty'}), 404
        subtotal = 0
        item_data = []
        for item in cart_items:
            itemid = item[0]
            itemname = item[1]
            item_price = float(item[2])
            item_quantity = int(item[3])
            item_category = item[4]
            item_imgname = item[5]
            total = item_price * item_quantity
            subtotal += total
            image_url=url_for('static', filename=f'uploads/{item_imgname}', _external=True)
            item_data.append({'itemid': itemid,'itemname': itemname,'price': item_price,'quantity': item_quantity,'category': item_category,'image': image_url,'total': total})
        delivery=40
        tax=round(subtotal*0.05,2)
        grand_total=subtotal+tax+delivery
        return jsonify({'status': 'success','cart_items': item_data,'summary': {'subtotal': subtotal,'delivery': delivery,'tax': tax,'grand_total': grand_total}}), 200
    except Exception as e:
        print("MYSQL Error:", str(e))
        return jsonify({'status': 'failed','message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()                        
 
@app.route('/api/cart/update',methods=['PUT'])
def updatecart():
    cursor=None
    try:
        #login check
        if not session.get('userid'):
            return jsonify({'status':'failed','message':'Please Login first'}),401
        data=request.get_json()
        if not data:
            return jsonify({'status':'failed','message':'No input data'}),400
        itemid=data.get('itemid')
        updated_quantity=int(data.get('quantity',0))
        #quantity validation
        if updated_quantity<=0:
            return jsonify({'status':'failed','message':'Quantity must be greater than 0'}),400
        #reconnect mysql automatically
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        userid=session.get('userid')
        cursor.execute('select quantity from cart where itemid=uuid_to_bin(%s) and userid=uuid_to_bin(%s)',[itemid,userid])
        cart_item=cursor.fetchone()
        if not cart_item:
            return jsonify({'status':'failed','message':'Item Not in cart'}),404
        #stock validation
        cursor.execute('select quantity from items where itemid=uuid_to_bin(%s)',[itemid])
        stock_item=cursor.fetchone()
        if not stock_item:
            return jsonify({'status':'failed','message':'Item Not Found'}),400
        available_stock=stock_item[0]
        if updated_quantity>available_stock:
            return jsonify({'status':'failed','message':'Insufficient Stock'}),400
        #update quantity in cart
        cursor.execute('''UPDATE cart set quantity=%s where itemid=uuid_to_bin(%s) and userid=uuid_to_bin(%s)''',[updated_quantity,itemid,userid])
        mydb.commit()
        return jsonify({'status':'success','message':'cart updated successfully'}),200
    except Exception as e:
        mydb.rollback()
        print('MYSQL ERROR :',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/cart/delete/<itemid>', methods=['DELETE'])
def deletecartitem(itemid):
    cursor = None
    try:
        # login check
        if not session.get('userid'):
            return jsonify({'status': 'failed','message': 'Please Login first'}), 401
        # reconnect mysql automatically
        try:
            uuid.UUID(itemid)
        except ValueError:
            return jsonify({'status': 'failed', 'message': 'Invalid item ID'}), 400
        mydb.ping(reconnect=True)
        cursor = mydb.cursor(buffered=True)
        userid = session.get('userid')
        # check item exists in cart
        cursor.execute('''SELECT * FROM cart WHERE itemid = uuid_to_bin(%s) AND userid = uuid_to_bin(%s)''', [itemid, userid])
        cart_item = cursor.fetchone()
        if not cart_item:
            return jsonify({'status': 'failed','message': 'Item not found in cart'}), 404
        # delete cart item
        cursor.execute('''DELETE FROM cart WHERE itemid = uuid_to_bin(%s) AND userid = uuid_to_bin(%s)''', [itemid, userid])
        mydb.commit()
        return jsonify({'status': 'success','message': 'Cart item deleted successfully'}), 200
    except Exception as e:
        print('MYSQL ERROR :', str(e))
        return jsonify({'status': 'failed','message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()   

@app.route('/api/payment/create-order', methods=['POST'])
def pay_cart():
    cursor=None
    try:
        if 'userid' not in session:
            return jsonify({'status':'failed','message':'Please login first'}),401
        data=request.get_json()
        payment_type=data.get('type','cart')
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        userid=session.get('userid')
        if payment_type=='cart':
            cursor.execute('''select bin_to_uuid(i.itemid),i.item_name,i.price,c.quantity,i.category,i.item_filename from cart c inner join items i on c.itemid=i.itemid where c.userid=uuid_to_bin(%s)''',[userid])
            cart_items=cursor.fetchall()
            if not cart_items:
                return jsonify({'status':'failed','message':'Cart is empty'}),401
        else:
            itemid=data.get('itemid')
            quantity=int(data.get('quantity',1))
            cursor.execute('''select bin_to_uuid(itemid),item_name,price,quantity,category,item_filename from items where itemid=bin_to_uuid(%s)''',[itemid])
            item=cursor.fetchone()
            if not item:
                return jsonify({'status':'failed','message':'Item not found'}),401
            available_stock=item[5]
            if quantity>available_stock:
                return jsonify({'status':'failed','message':'Insufficient stock'}),400
            cart_items=[(item[0],item[1],item[2],quantity,item[3],item[4])]
        #empty cart check
        if not cart_items:
            return jsonify({'status':'failed','message':'Cart is empty'}), 404
        subtotal = 0
        item_data = []
        for item in cart_items:
            itemid = item[0]
            itemname = item[1]
            item_price = float(item[2])
            item_quantity = int(item[3])
            item_category = item[4]
            item_imgname = item[5]
            amount = item_price * item_quantity
            subtotal += amount
            image_url=url_for('static', filename=f'uploads/{item_imgname}', _external=True)
            item_data.append({'itemid': itemid,'itemname': itemname,'price': item_price,'quantity': item_quantity,'category': item_category,'image': image_url,'amount': amount})
        delivery=40
        tax=round(subtotal*0.05,2)
        grand_total=subtotal+tax+delivery
        razorpay_amount=int(grand_total*100)
        #creating razorpay order
        order=client.order.create({
            "amount": razorpay_amount,
            "currency": "INR",
            "receipt": str(userid),
            "payment_capture": 1
        })
        print('Order created')
        return jsonify({'status': 'success','order':{
            'order_id': order['id'],
            'amount': order['amount'],
            'currency': order['currency']},
            'cart_items': item_data,
            'summary': {
                'subtotal': subtotal,
                'delivery': delivery,
                'tax': tax,
                'grand_total': grand_total},
            'razorpay_key': "rzp_test_SzpzzMA7RLXN7K"})
    except Exception as e:
        print('Payment Error:', str(e))
        return jsonify({'status': 'failed','message': str(e)}), 500
    finally:  
        if cursor:
            cursor.close()

@app.route('/api/payment/verify',methods=['POST'])
def verify_payment():
    cursor=None
    try:
        data=request.get_json()
        #------------- GET FRONTEND data
        payment_id=data.get('razorpay_payment_id')
        order_id=data.get('razorpay_order_id')
        signature=data.get('razorpay_signature')
        mode=data.get('mode','cart')

        #------- verify razorpay signature----
        params_dict={
            'razorpay_order_id':order_id,
            'razorpay_payment_id':payment_id,
            'razorpay_signature':signature
        }
        try:
            client.utility.verify_payment_signature(params_dict)
        except Exception as e:
            print('Payment Verification failed ',str(e))
            return jsonify({'status':'failed','message':'Payment verification failed'}),400
        #--------Login validation------
        if 'userid' not in session:
            return jsonify({'status':'failed','message':'Pls login'}),401
        #reconnect the mysql connection automatically
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        userid=session.get('userid')
        #---------  Get the cart items-------
        if mode =='cart':
            cursor.execute('''select bin_to_uuid(i.itemid),i.item_name,i.price,c.quantity,i.category,i.item_filename from cart inner join items on c.itemid=i.itemid and c.userid=uuid_to_bin(%s)''',[userid])
            cart_items=cursor.fetchall()
        #---- single buy-----
        else:
            itemid=data.get('itemid')
            quantity=int(data.get('quantity',1))
            cursor.execute('''select bin_to_uuid(itemid),item_name,price,category,item_filename,quantity from items where itemid=uuid_to_bin(%s)''',[itemid])
            item=cursor.fetchone()
            if not item:
                return jsonify({'status':'failed','message':'item not found'}),404
            available_stock=item[5]
            if available_stock < quantity:
                return jsonify({'status':'failed','message':'Insufficient stock'}),400
            cart_items=[(item[0],item[1],item[2],quantity,item[3],item[4])]
        #--- Cart empty check
        if not cart_items:
            return jsonify({'status':'failed','message':'cart empty'}),404
        # calculate total
        subtotal=0
        for item in cart_items:
            itemid=item[0]
            itemname=item[1]
            item_price=float(item[2])
            item_quantity=int(item[3])
            item_category=item[4]
            item_imgname=item[5]
            amount=item_price * item_quantity
            subtotal += amount
            image_url=url_for('static',filename=f'uploads/{item_imgname}',_external=True)
        delivery=40
        tax=round(subtotal*0.05,2)
        grand_total=subtotal+tax+delivery
        #-------- STORE orders table
        cursor.execute('''insert into orders(razorpay_ordid,razorpay_payment,userid,total_amount,delivery,tax,grand_total) values(%s,%s,uuid_to_bin(%s),%s,%s,%s,%s)''',[order_id,payment_id,userid,subtotal,delivery,tax,grand_total])
        order_table_id=cursor.lastrowid  #fetching recent created orderid
        #------------------ store order item details
        insert_item_query='''insert into order_items(orderid,itemid,item_name,item_price,ord_quantity,subtotal,item_category,item_filename) values(%s,uuid_to_bin(%s),%s,%s,%s,%s,%s,%s)'''
        ordered_items=[]
        for item in cart_items:
            itemid=item[0]
            item_name=item[1]
            item_price=float(item[2])
            item_quantity=int(item[3])
            item_category=item[4]
            item_img=item[5]
            amount=item_price * item_quantity
            cursor.execute(insert_item_query,[order_table_id,itemid,item_name,item_price,item_quantity,amount,item_category,item_img])
        #reduce stock
        cursor.execute('update items set quantity=quantity-%s where itemid=uuid_to_bin(itemid)',[item_quantity,itemid])
        ordered_items.append({'itemid':itemid,'itemname':item_name,'price':item_price,'quantity':item_quantity,'subtotal':amount})
        #  clear cart
        if mode=='cart':
            cursor.execute('delete from cart where userid=uuid_to_bin(%s)',[userid])
        mydb.commit() # save orders,order_items,cart tables
        #--------- success response
        return jsonify({'status':'success','message':'payment verified successfully','payment':{'payment_id':payment_id,'order_id':order_id},'summary':{'subtotal':subtotal,'delivery':delivery,'tax':tax,'grand_total':grand_total},'ordered_items':ordered_items})
    except Exception as e:
        mydb.rollback()
        print("Mysql Error:",str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()  

@app.route('/api/myorders',methods=['GET'])
def myorders():
    cursor=None
    try:
        if not 'userid' not in session:
            return jsonify({'status':'failed','message':'pls login first'}),401
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        userid=session.get('userid')
        #fetch all orders
        cursor.execute('''select orderid,razorpay_ordid,razorpay_payment,total_amount,delivery,
                        tax,grand_total,created_at from orders where userid=uuid_to_bin(%s) order by created_at desc''',[userid])
        orders=cursor.fetchall()
        all_orders=[]
        for order in orders:
            orderid=order[0]
            #fetch ordered items
            cursor.execute('''select bin_to_uuid(itemid) ,item_name,item_price,item_quantity,subtotal,item_category,
                           item_filename from order_items where orderid=%s''',[orderid])
            items=cursor.fetchall()
            order_items=[]
            for item in items:
                image_url=url_for('static',filename=f'uplaods/{item[6]}',_external=True)
                order_items.append({
                    'itemid':item[0],
                    'itemname':item[1],
                    'price':float(item[2]),
                    'quantity':item[3],
                    'subtotal':float(item[4]),
                    'category':item[5],
                    'image':image_url
                })
            all_orders.append({
                    "orderid":orderid,
                    "razorpay_order_id":order[1],
                    "razor_payment_id":order[2],
                    "subtotal":float(order[3]),
                    "delivery":float(order[4]),
                    "tax":float(order[5]),
                    "grand_total":float(order[6]),
                    "created_at":str(order[7]),
                    "items":order_items
            })
        return jsonify({'status':'success','orders':all_orders}),200
    except Exception as e:
        print('MYSQL error:',str(e))
        return jsonify({'status':'failed','message':str(e)})
    finally:
        if cursor:
            cursor.close()    

@app.route('/api/products',methods=['GET'])
def index():
    cursor=None
    try:
        mydb.ping(reconnect=True)
        cursor=mydb.cursor(buffered=True)
        cursor.execute('select bin_to_uuid(itemid),item_name,item_description,item_about,price,quantity,category,item_filename from items')
        allitems_data=cursor.fetchall()
        products=[]
        for item in allitems_data:
            products.append({
                'itemid':item[0],
                'itemname':item[1],
                'item_desc':item[2],
                'item_about':item[3],
                'price':float(item[4]),
                'quantity':int(item[5]),
                'category':item[6],
                'image_url':url_for('static', filename=f'uploads/{item[7]}, _external=True')
            })
        return jsonify({'status':'success','products':products}),200
    except Exception as e:
        print('MYSQL Error:',str(e))
        return jsonify({'status':'failed','message':str(e)}),500
    finally:
        if cursor:
            cursor.close()

@app.route('/api/user/logout', methods=['POST'])
def userlogout():
    try:
        if 'userid' not in session:
            return jsonify({'status': 'failed','message': 'Please login first'}), 401
        # Clear all session data
        session.clear()
        return jsonify({'status': 'success','message': 'Logout successful'}), 200
    except Exception as e:
        return jsonify({'status': 'failed','message': str(e)}), 500                        

if __name__=='__main__':
    app.run()