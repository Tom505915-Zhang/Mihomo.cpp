bool available(){return true;}
Bytes digest(const Bytes&s,const Bytes&key={}){Bytes b(key.empty()?16:20,0);
if(key.empty())EVP_Digest(s.data(),s.size(),(unsigned char*)b.data(),nullptr,EVP_md5(),nullptr);
else HMAC(EVP_sha1(),key.data(),key.size(),(unsigned char*)s.data(),s.size(),(unsigned char*)b.data(),nullptr);
return b;}
Bytes salt(int n){Bytes b(n,0);check(RAND_bytes((unsigned char*)b.data(),n)==1);return b;}
Bytes cryptBlock(bool enc,const Bytes&key,const Bytes&iv,Bytes in){
int n=in.size()-(enc?0:16);Bytes out(n+16,0);int l=0,j=0;
unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);auto c=ctx.get();
check(EVP_CipherInit_ex(c,key.size()==16?EVP_aes_128_gcm():EVP_aes_256_gcm(),nullptr,(unsigned char*)key.data(),(unsigned char*)iv.data(),enc)==1);
if(!enc)check(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,in.data()+n)==1);
check(EVP_CipherUpdate(c,(unsigned char*)out.data(),&l,(unsigned char*)in.data(),n)==1);
check(EVP_CipherFinal_ex(c,(unsigned char*)out.data()+l,&j)==1);
if(enc)check(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,out.data()+n)==1);
else out.resize(n);return out;}
